//! Native background operations, typed progress and a complete disk journal.
use super::journal::Journal;
use super::{Action, Event, Level, Notice, Outcome, Record, Setup, Tone, progress};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex, mpsc::Sender},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zalivka::{
    localization::{format as trf, text as tr},
    storage,
};

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

pub(super) struct Job {
    pub(super) id: u64,
    pub(super) action: Action,
    pub(super) started: Instant,
    pub(super) context: progress::Context,
    pub(super) journal: Arc<Mutex<Journal>>,
    pub(super) completion: Option<Completion>,
    pub(super) close_when_done: bool,
    pub(super) restore_completed: bool,
    pub(super) transfers: BTreeMap<u64, Transfer>,
    verification: Option<VerificationProgress>,
    overall_operations: BTreeMap<u64, Operation>,
    pub(super) overall_fraction: Option<f32>,
    restore_stage: Option<&'static str>,
    checkpoint: Option<String>,
    pub(super) last_activity: Instant,
}

struct VerificationProgress {
    entries: usize,
    finished: usize,
    bytes: Option<u64>,
    read: u64,
}

impl VerificationProgress {
    fn advance(&mut self, update: &progress::Update) -> f32 {
        let read = self.read.saturating_add(update.completed);
        let fraction = if let Some(total) = self.bytes.filter(|total| *total > 0) {
            read as f32 / total as f32
        } else {
            // ZIP data descriptors can leave the uncompressed total unknown.
            (self.finished as f32 + update.fraction().unwrap_or_default())
                / self.entries.max(1) as f32
        };
        if update.finished {
            self.finished += 1;
            self.read = read;
        }
        // Ticket comparisons and the report still follow the last ZIP entry.
        fraction.min(0.99)
    }
}

#[derive(Default)]
struct Operation {
    weight: u64,
    percent: u64,
    completed: u64,
}

impl Operation {
    fn advance(&mut self, percent: u64) {
        self.percent = self.percent.max(percent);
        // PRProgressComputeOverallProgress truncates each weighted contribution
        // to whole units before summing. Keep the multiply wide enough for u64.
        let completed = (u128::from(self.weight) * u128::from(self.percent) / 100) as u64;
        self.completed = self.completed.max(completed);
    }
}

pub(super) struct Transfer {
    pub(super) update: progress::Update,
    pub(super) received: Instant,
}
impl Transfer {
    pub(super) fn speed(&self, now: Instant) -> f64 {
        if now.duration_since(self.received) > Duration::from_secs(2) {
            0.0
        } else {
            self.update.bytes_per_second
        }
    }
    pub(super) fn remaining(&self, now: Instant) -> Option<u64> {
        let bytes = self.update.total?.saturating_sub(self.update.completed);
        let speed = self.speed(now);
        (bytes > 0 && speed > 0.0 && !self.update.finished)
            .then(|| (bytes as f64 / speed).ceil() as u64)
    }
}

/// The worker owns the outcome. The journal and GUI derive their presentation
/// from this same result, including errors discovered while writing its tail.
#[derive(Default)]
pub(super) struct Completion {
    pub(super) success: bool,
    pub(super) cancelled: bool,
    pub(super) reboot_required: bool,
    pub(super) warning: Option<String>,
    pub(super) journal_error: Option<String>,
    pub(super) outcome: Option<Outcome>,
}

impl Job {
    pub(super) fn new(
        id: u64,
        action: Action,
        context: progress::Context,
        journal: Arc<Mutex<Journal>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            id,
            action,
            started: now,
            context,
            journal,
            completion: None,
            close_when_done: false,
            restore_completed: false,
            transfers: BTreeMap::new(),
            verification: None,
            overall_operations: BTreeMap::new(),
            overall_fraction: None,
            restore_stage: None,
            checkpoint: None,
            last_activity: now,
        }
    }

    pub(super) fn phase(&self) -> String {
        if let Some(state) = &self.verification {
            return if state.finished < state.entries {
                trf(
                    "Checking file {current} of {total}",
                    &[&(state.finished + 1).to_string(), &state.entries.to_string()],
                )
            } else {
                tr("Finishing verification…")
            };
        }
        if matches!(self.action, Action::Verify | Action::Download | Action::Plan)
            && let Some(transfer) = self.transfers.values().next_back()
        {
            return match transfer.update.stage.as_str() {
                "IPSW verification" => tr("Checking archive checksum…"),
                stage => tr(stage),
            };
        }
        if self.restore_completed {
            return tr(self.action.labels().completed);
        }
        let action = self.action;
        if let Some(name) = &self.checkpoint {
            return if action == Action::EnterDfu {
                tr("Waiting for the Mac to enter DFU mode")
            } else {
                trf("Stage: {}", &[&name.replace('_', " ")])
            };
        }
        if let Some(stage) = self.restore_stage {
            return tr(stage);
        }
        tr(match action {
            Action::InstallUdev => "Approve the Linux administrator prompt",
            Action::EnterDfu => "Approve the macOS administrator prompt",
            Action::Inspect => "Reading IPSW metadata",
            Action::Plan => "Checking boot components",
            _ if action.requires_admin() => "Approve the Windows administrator prompt",
            _ => "Preparing",
        })
    }

    pub(super) fn can_stop(&self) -> bool {
        !self.action.writes_device() && !self.action.requires_admin()
    }

    pub(super) fn stop(&self) -> std::io::Result<()> {
        if !self.can_stop() || self.completion.is_some() {
            return Err(std::io::Error::other("This operation cannot be stopped right now"));
        }
        self.context.cancel();
        Ok(())
    }

    pub(super) fn pending_logs(&self) -> Option<(VecDeque<Record>, Option<String>)> {
        // Rendering never waits for disk I/O in the journal thread.
        let mut journal = match self.journal.try_lock() {
            Ok(journal) => journal,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(journal.drain())
    }

    pub(super) fn progress(&mut self, event: progress::Event) {
        self.last_activity = Instant::now();
        match event {
            progress::Event::VerificationStarted { entries, bytes } => {
                self.verification =
                    Some(VerificationProgress { entries, finished: 0, bytes, read: 0 });
                self.overall_fraction = Some(0.0);
            }
            progress::Event::Transfer(update) => {
                if let Some(state) = &mut self.verification {
                    self.overall_fraction = Some(state.advance(&update));
                }
                if update.finished {
                    self.transfers.remove(&update.id);
                } else {
                    let transfer = Transfer { update, received: self.last_activity };
                    self.transfers.insert(transfer.update.id, transfer);
                }
            }
            progress::Event::RestoreStage(stage) => {
                self.restore_stage = Some(stage);
                self.checkpoint = None;
            }
            progress::Event::RestoreCompleted => {
                self.restore_completed = true;
                self.overall_fraction = Some(1.0);
                self.transfers.clear();
            }
            progress::Event::Checkpoint { name, complete: false } => self.checkpoint = Some(name),
            progress::Event::Checkpoint { name, complete: true } => {
                if self.restore_stage.is_some() && self.checkpoint.as_ref() == Some(&name) {
                    self.checkpoint = None;
                }
            }
            progress::Event::Log(_)
            | progress::Event::ProvisioningWarning { .. }
            | progress::Event::RebootRequired => {}
            progress::Event::OperationWeights { weights, progresses } => {
                // Weights can arrive after progress, or temporarily omit an
                // operation. Retain its measured progress across both cases.
                for operation in self.overall_operations.values_mut() {
                    operation.weight = 0;
                }
                for (id, weight) in weights {
                    let operation = self.overall_operations.entry(id).or_default();
                    operation.weight = weight;
                    operation.completed = operation.completed.min(weight);
                    operation.advance(operation.percent);
                }
                for (id, completed) in progresses {
                    if let Some(operation) = self.overall_operations.get_mut(&id) {
                        operation.completed =
                            operation.completed.max(completed.min(operation.weight));
                    }
                }
                self.update_overall();
            }
            progress::Event::OperationProgress { operation, progress } => {
                // Apple's progress accumulator counts -1 as the full weight
                // of this operation. This is not a successful restore status.
                let percent = match progress {
                    -1 => 100,
                    0..=100 => progress as u64,
                    _ => return,
                };
                self.overall_operations.entry(operation).or_default().advance(percent);
                self.update_overall();
            }
        }
    }

    fn update_overall(&mut self) {
        let mut total = 0.0;
        let mut completed = 0.0;
        for operation in self.overall_operations.values() {
            total += operation.weight as f64;
            completed += operation.completed.min(operation.weight) as f64;
        }
        if total > 0.0 && !self.restore_completed {
            // The device advertises weights for selected operations only. Keep
            // this estimate monotonic and reserve 100% for RestoreCompleted.
            let percent = ((completed / total) as f32 * 100.0).trunc().min(99.0);
            let fraction = percent / 100.0;
            self.overall_fraction = Some(self.overall_fraction.unwrap_or_default().max(fraction));
        }
    }

    pub(super) fn worker_context(
        id: u64,
        journal: &Arc<Mutex<Journal>>,
        tx: &Sender<Event>,
        reboot_required: bool,
    ) -> Result<(progress::Context, Arc<Mutex<Completion>>)> {
        let log_journal = journal.clone();
        let completion =
            Arc::new(Mutex::new(Completion { reboot_required, ..Completion::default() }));
        let completion_events = completion.clone();
        let events = tx.clone();
        let context = progress::Context::new(move |event| {
            match event {
                progress::Event::Log(record) => return lock(&log_journal).record(record),
                progress::Event::ProvisioningWarning { ref message } => {
                    lock(&completion_events).warning = Some(message.clone());
                }
                progress::Event::RebootRequired => lock(&completion_events).reboot_required = true,
                _ => {}
            }
            let _ = events.send(Event::Progress(id, event));
        });
        let journal = journal.clone();
        let context = context
            .with_async_logs(move || {
                lock(&journal).flush();
            })
            .context("starting journal thread")?;
        Ok((context, completion))
    }

    pub(super) fn spawn(
        id: u64,
        action: Action,
        setup: Setup,
        tx: &Sender<Event>,
        reboot_required: bool,
    ) -> Result<(Self, PathBuf)> {
        let directory = storage::log_directory()?;
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let labels = action.labels();
        let name = format!("{}-{stamp}", labels.log_name);
        let path = directory.join(format!("{name}.log"));
        let transcript = directory.join(format!("{name}.jsonl"));
        setup.validate(action)?;
        let mut journal = Journal::new(storage::create_output(&path)?);
        let mut message = format!("Starting {}; version={}", labels.title, zalivka::VERSION);
        if let Some(ecid) = setup.ecid
            && (action.writes_device() || action == Action::Download)
        {
            message.push_str(&format!("; ECID={ecid:016x}"));
        }
        journal.record(Record::new(Level::Info, "session", message));
        journal.flush();
        let journal = Arc::new(Mutex::new(journal));
        let (context, completion) = Self::worker_context(id, &journal, tx, reboot_required)?;
        let job = Self::new(id, action, context.clone(), journal.clone());
        let started = job.started;
        let tx = tx.clone();
        std::thread::Builder::new()
            .name(format!("zalivka-{}", labels.log_name))
            .spawn(move || {
                let result = context.run(|| {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        setup.run(action, &transcript)
                    }))
                    .unwrap_or_else(|panic| {
                        let message = panic
                            .downcast_ref::<String>()
                            .map(String::as_str)
                            .or_else(|| panic.downcast_ref::<&str>().copied())
                            .unwrap_or("unknown panic");
                        Err(anyhow::anyhow!("Operation thread: {message}"))
                    });
                    if let Err(error) = &result
                        && !context.cancelled()
                    {
                        zalivka::log!(Error, "app", "{error:#}");
                    }
                    result
                });
                let mut completion = std::mem::take(&mut *lock(&completion));
                completion.success = result.is_ok();
                completion.outcome = result.ok().flatten();
                let completion = completion.finish(action, started, &context, &journal);
                let _ = tx.send(Event::Finished(id, completion));
            })
            .context("starting native operation")?;
        Ok((job, path))
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.can_stop() && self.completion.is_none() {
            self.context.cancel();
        }
    }
}

impl Completion {
    pub(super) fn finish(
        mut self,
        action: Action,
        started: Instant,
        context: &progress::Context,
        journal: &Mutex<Journal>,
    ) -> Self {
        // Child services have stopped. Drain their messages, write the result,
        // then include failures from that final write before publishing it.
        self.flush_logs(context, journal);
        context.run(|| zalivka::logging::publish(self.record(action, started)));
        self.flush_logs(context, journal);
        self
    }

    fn flush_logs(&mut self, context: &progress::Context, journal: &Mutex<Journal>) {
        if let Err(error) = context.flush_logs() {
            self.journal_error.get_or_insert_with(|| error.to_string());
        }
        self.cancelled = context.cancelled();
        if let Some(error) = &lock(journal).error {
            self.journal_error.get_or_insert_with(|| error.clone());
        }
    }

    fn status(&self, action: Action) -> (String, &str, Tone) {
        let labels = action.labels();
        if self.cancelled {
            return ("Operation stopped".into(), "", Tone::Neutral);
        }
        if !self.success {
            return (
                format!("{}: error", labels.title),
                "See the journal for details.",
                Tone::Error,
            );
        }
        if matches!(action, Action::PrepareWindows | Action::ResetDrivers) && self.reboot_required {
            return (
                "Restart Windows".into(),
                "Driver installed. Restart Windows before restoring the Mac.",
                Tone::Neutral,
            );
        }
        if action.writes_device()
            && let Some(warning) = self.warning.as_deref()
        {
            return (format!("{}: check activation", labels.completed), warning, Tone::Neutral);
        }
        match &self.outcome {
            Some(Outcome::Verified(summary)) if summary.partial() => {
                return ("IPSW verification incomplete".into(), "", Tone::Neutral);
            }
            Some(Outcome::Planned { plan, .. })
                if plan
                    .filesystem_checks
                    .as_ref()
                    .is_some_and(|checks| checks.iter().any(|file| file.incomplete())) =>
            {
                return ("Filesystem checks incomplete".into(), "", Tone::Neutral);
            }
            _ => {}
        }
        let detail = match action {
            Action::Restore | Action::Revive => progress::MAC_STARTUP_HINT,
            Action::ResetDrivers => "Reconnect the Mac and enter DFU mode.",
            Action::InstallUdev => "Reconnect the USB cable to apply the new access rules.",
            _ => "",
        };
        let report_missing = matches!(self.outcome.as_ref().and_then(Outcome::report), Some(None));
        let tone = if self.journal_error.is_some() || report_missing {
            Tone::Neutral
        } else {
            Tone::Success
        };
        (labels.completed.into(), detail, tone)
    }

    pub(super) fn into_notice(self, action: Action) -> Notice {
        let (title, detail, tone) = self.status(action);
        let detail = detail.to_owned();
        let outcome = self.outcome.filter(|_| self.success && !self.cancelled);
        let expires_at = (self.journal_error.is_none()
            && !matches!(outcome, Some(Outcome::Downloaded { .. } | Outcome::Planned { .. }))
            && (tone == Tone::Success || self.cancelled))
            .then(|| Instant::now() + super::NOTICE_LIFETIME);
        Notice {
            title,
            detail,
            outcome,
            journal_error: self.journal_error,
            tone,
            expires_at,
        }
    }

    fn record(&self, action: Action, started: Instant) -> Record {
        let (title, _, tone) = self.status(action);
        let mut message =
            format!("{title}; elapsed={}", super::elapsed_text(started.elapsed().as_secs()));
        if let Some(error) = &self.journal_error {
            message.push_str(&format!("; Disk journal incomplete: {error}"));
        }
        Record::new(
            match tone {
                Tone::Error => Level::Error,
                Tone::Neutral if !self.cancelled => Level::Warning,
                _ => Level::Info,
            },
            "session",
            message,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_log_worker_preserves_the_operation_result() {
        for success in [false, true] {
            let context = progress::Context::new(|_| {})
                .with_async_logs(|| panic!("injected log worker failure"))
                .unwrap();
            let journal = Mutex::new(Journal::new(tempfile::tempfile().unwrap()));
            let completion = Completion { success, ..Completion::default() }.finish(
                Action::Verify,
                Instant::now(),
                &context,
                &journal,
            );
            assert_eq!(completion.success, success);
            assert!(completion.journal_error.is_some());
            let notice = completion.into_notice(Action::Verify);
            assert_eq!(notice.tone, if success { Tone::Neutral } else { Tone::Error });
            assert!(notice.journal_error.is_some());
        }
    }

    #[test]
    fn polling_gui_logs_does_not_wait_for_the_journal_mutex() {
        let log = tempfile::tempfile().unwrap();
        let job = Job::new(
            1,
            Action::Verify,
            progress::Context::new(|_| {}),
            Arc::new(Mutex::new(Journal::new(log))),
        );
        let journal = job.journal.clone();
        let locked = journal.lock().unwrap();
        let (done, result) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            done.send(job.pending_logs()).unwrap();
        });
        let pending = result.recv_timeout(Duration::from_secs(5));
        drop(locked);
        reader.join().unwrap();
        assert!(pending.expect("GUI waited for the disk journal").is_none());
    }
}
