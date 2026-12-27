//! Transfer identities, byte counters and operation progress shared with the GUI.
use crate::logging::{Level, Queue, Record};
use std::{
    cell::RefCell,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub const MAC_STARTUP_HINT: &str = "Check that the Mac starts. If it shows the Activate Mac screen, connect the Mac to Wi-Fi or Ethernet and complete activation.";
const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const INTERVAL: Duration = Duration::from_millis(500);
static NEXT_TRANSFER: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static CURRENT: RefCell<Option<Context>> = const { RefCell::new(None) };
}
type CancelAction = Box<dyn FnOnce() + Send>;

/// One native operation: typed events, complete diagnostics and cooperative stop.
#[derive(Clone)]
pub struct Context {
    output: Arc<dyn Fn(Event) + Send + Sync>,
    logs: Option<Queue>,
    cancelled: Arc<AtomicBool>,
    cancel_actions: Arc<Mutex<Vec<CancelAction>>>,
}

impl Context {
    pub fn new(output: impl Fn(Event) + Send + Sync + 'static) -> Self {
        Self {
            output: Arc::new(output),
            logs: None,
            cancelled: Arc::new(AtomicBool::new(false)),
            cancel_actions: Arc::default(),
        }
    }

    /// Keep progress immediate while formatting and writing diagnostics separately.
    pub fn with_async_logs(mut self, flush: impl Fn() + Send + 'static) -> io::Result<Self> {
        let output = self.output.clone();
        self.logs = Some(Queue::new(move |record| match record {
            Some(record) => output(Event::Log(record)),
            None => flush(),
        })?);
        Ok(self)
    }

    /// Called at completion and before taking a complete journal snapshot.
    pub fn flush_logs(&self) -> io::Result<()> {
        self.logs.as_ref().map_or(Ok(()), Queue::flush)
    }

    fn log(&self, record: Record) {
        Queue::deliver(self.logs.as_ref(), record, |record| (self.output)(Event::Log(record)));
    }

    pub fn run<T>(&self, task: impl FnOnce() -> T) -> T {
        struct Reset(Option<Context>);
        impl Drop for Reset {
            fn drop(&mut self) {
                CURRENT.set(self.0.take());
            }
        }
        let _reset = Reset(CURRENT.replace(Some(self.clone())));
        task()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let actions =
            std::mem::take(&mut *self.cancel_actions.lock().unwrap_or_else(|e| e.into_inner()));
        for action in actions {
            action();
        }
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

pub(crate) fn active() -> bool {
    CURRENT.with_borrow(Option::is_some)
}

pub(crate) fn log(record: Record) -> Result<(), Record> {
    let Some(context) = CURRENT.with_borrow(Clone::clone) else {
        return Err(record);
    };
    context.log(record);
    Ok(())
}

/// Carry the current operation into its FDR, USB and request threads.
pub(crate) fn inherit<T>(task: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let context = CURRENT.with_borrow(Clone::clone);
    move || match context {
        Some(context) => context.run(task),
        None => task(),
    }
}

pub fn check_cancelled() -> io::Result<()> {
    if CURRENT.with_borrow(|slot| slot.as_ref().is_some_and(Context::cancelled)) {
        Err(io::Error::other("Operation stopped"))
    } else {
        Ok(())
    }
}

pub(crate) fn on_cancel(action: impl FnOnce() + Send + 'static) {
    if let Some(context) = CURRENT.with_borrow(Clone::clone) {
        let mut actions = context.cancel_actions.lock().unwrap_or_else(|e| e.into_inner());
        if context.cancelled() {
            drop(actions);
            action();
        } else {
            actions.push(Box::new(action));
        }
    }
}
/// Worker state is independent of human-readable logs and their retained history.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Log(Record),
    Transfer(Update),
    /// Marks the start of the sequential ZIP entry transfers, after any
    /// separate whole-archive checksum pass.
    VerificationStarted {
        entries: usize,
        bytes: Option<u64>,
    },
    /// Host activity before, between and after restored's own checkpoints.
    RestoreStage(&'static str),
    RestoreCompleted,
    ProvisioningWarning {
        message: String,
    },
    RebootRequired,
    Checkpoint {
        name: String,
        complete: bool,
    },
    OperationWeights {
        weights: Vec<(u64, u64)>,
        /// Completed weight units from restored, not percentages.
        progresses: Vec<(u64, u64)>,
    },
    OperationProgress {
        operation: u64,
        progress: i64,
    },
}

impl Event {
    pub fn emit(self) {
        if let Some(context) = CURRENT.with_borrow(Clone::clone) {
            if let Self::Log(record) = self {
                context.log(record);
            } else {
                (context.output)(self);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    pub id: u64,
    pub stage: String,
    pub completed: u64,
    pub total: Option<u64>,
    pub bytes_per_second: f64,
    pub elapsed_seconds: f64,
    /// This stream ended; its job result determines success, including retries.
    pub finished: bool,
}

impl Update {
    pub fn fraction(&self) -> Option<f32> {
        self.total.map(|total| {
            if total == 0 {
                1.0
            } else {
                self.completed as f32 / total as f32
            }
        })
    }

    pub fn summary(&self) -> String {
        let speed = self.bytes_per_second / MIB as f64;
        if self.finished {
            format!(
                "{}: complete; {}; {:.1} s; {speed:.1} MiB/s",
                self.stage,
                human_bytes(self.completed),
                self.elapsed_seconds
            )
        } else {
            format!(
                "{}: {}; {speed:.1} MiB/s",
                self.stage,
                transfer_size(self.completed, self.total)
            )
        }
    }

    fn log(&self, level: Level) {
        crate::logging::emit(level, "transfer", format_args!("{}", self.summary()));
    }
}

pub struct Progress {
    id: u64,
    stage: String,
    total: Option<u64>,
    completed: u64,
    initial_bytes: u64,
    started: Instant,
    sampled_at: Instant,
    sampled_bytes: u64,
    logged_at: Instant,
    finished: bool,
}

impl Progress {
    pub fn new(stage: impl Into<String>, total: Option<u64>, completed: u64) -> Self {
        let total = total.filter(|total| *total >= completed);
        let now = Instant::now();
        let progress = Self {
            id: NEXT_TRANSFER.fetch_add(1, Ordering::Relaxed),
            stage: stage.into(),
            total,
            completed,
            initial_bytes: completed,
            started: now,
            sampled_at: now,
            sampled_bytes: completed,
            logged_at: now,
            finished: false,
        };
        Event::Transfer(progress.update(now)).emit();
        crate::logging::emit(
            progress.level(),
            "transfer",
            format_args!("{}: started; {}", progress.stage, transfer_size(completed, total)),
        );
        progress
    }

    pub(crate) fn completed(&self) -> u64 {
        self.completed
    }

    pub(crate) fn remaining(&self) -> Option<u64> {
        self.total.map(|total| total.saturating_sub(self.completed))
    }

    pub(crate) fn read_chunks(
        &mut self,
        reader: &mut impl io::Read,
        mut consume: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut buffer = vec![0; MIB as usize];
        loop {
            check_cancelled()?;
            let n = match reader.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            consume(&buffer[..n])?;
            self.advance(n as u64);
        }
    }

    pub fn advance(&mut self, bytes: u64) {
        if self.finished {
            return;
        }
        self.completed = self.completed.saturating_add(bytes);
        if let Some(total) = self.total
            && self.completed > total
        {
            crate::log!(
                Warning,
                "transfer",
                "{}: measured bytes ({}) exceed the declared total ({total}); total is now unknown",
                self.stage,
                self.completed
            );
            self.total = None;
        }
        let now = Instant::now();
        if now.duration_since(self.sampled_at) >= INTERVAL {
            let update = self.update(now);
            if now.duration_since(self.logged_at) >= Duration::from_secs(30) {
                update.log(self.level());
                self.logged_at = now;
            }
            Event::Transfer(update).emit();
            self.sampled_at = now;
            self.sampled_bytes = self.completed;
        }
    }

    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let update = self.update(Instant::now());
        update.log(self.level());
        Event::Transfer(update).emit();
    }

    pub fn report(&self) {
        if !self.finished {
            Event::Transfer(self.update(Instant::now())).emit();
        }
    }

    fn level(&self) -> Level {
        if self.total.unwrap_or(self.completed) >= 64 * MIB {
            Level::Info
        } else {
            Level::Debug
        }
    }

    fn update(&self, now: Instant) -> Update {
        let (since, baseline) = if self.finished {
            (self.started, self.initial_bytes)
        } else {
            (self.sampled_at, self.sampled_bytes)
        };
        let elapsed = now.duration_since(since).as_secs_f64();
        Update {
            id: self.id,
            stage: self.stage.clone(),
            completed: self.completed,
            total: self.total,
            bytes_per_second: if elapsed > 0.0 {
                (self.completed - baseline) as f64 / elapsed
            } else {
                0.0
            },
            elapsed_seconds: now.duration_since(self.started).as_secs_f64(),
            finished: self.finished,
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        // Interrupted requests also end their stream.
        // A retry gets a new identity; do not leave the previous card behind.
        if !self.finished {
            self.finished = true;
            Event::Transfer(self.update(Instant::now())).emit();
        }
    }
}

fn transfer_size(completed: u64, total: Option<u64>) -> String {
    let size = human_bytes(completed);
    match total {
        Some(total) => format!("{size} / {}", human_bytes(total)),
        None => size,
    }
}

/// Return the rounded value and its IEC unit separately for localized displays.
pub fn byte_parts(bytes: u64) -> (String, &'static str) {
    match bytes {
        GIB.. => (format!("{:.2}", bytes as f64 / GIB as f64), "GiB"),
        MIB.. => (format!("{:.1}", bytes as f64 / MIB as f64), "MiB"),
        KIB.. => (format!("{:.1}", bytes as f64 / KIB as f64), "KiB"),
        _ => (bytes.to_string(), "B"),
    }
}

pub fn human_bytes(bytes: u64) -> String {
    let (value, unit) = byte_parts(bytes);
    format!("{value} {unit}")
}

#[cfg(test)]
#[path = "../tests/unit/progress.rs"]
mod tests;
