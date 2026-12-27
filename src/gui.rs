//! GUI state and background work, independent of the window and renderer.
mod activity;
mod desktop;
mod events;
mod icons;
mod journal;
mod options;
mod setup;
mod ui;
mod worker;

use anyhow::{Context, Result};
pub(crate) use desktop::run;
use setup::{Action, Outcome, Setup};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender},
    task::Waker,
    time::{Duration, Instant},
};
use worker::{Completion, Job};
use zalivka::{
    catalog,
    device::{DeviceInfo, Mode},
    drivers,
    localization::{format as trf, text as tr},
    logging::{Level, Record},
    mac_images::{self, MacModel},
    progress, usb,
};

const SCAN_INTERVAL: Duration = Duration::from_secs(2);
const IDLE_SCAN_INTERVAL: Duration = Duration::from_secs(10);
const USB_RETRY_INTERVAL: Duration = Duration::from_millis(500);
const UI_REFRESH_INTERVAL: Duration = Duration::from_millis(500);
const NOTICE_LIFETIME: Duration = Duration::from_secs(5);

fn push_log(records: &mut VecDeque<Record>, record: Record) {
    records.push_back(record);
    if records.len() > 4000 {
        // Preserve operation history when diagnostic records fill the buffer.
        let index = records.iter().position(|record| record.level < Level::Info).unwrap_or(0);
        records.remove(index);
    }
}

#[derive(Clone, Copy)]
enum Picker {
    Firmware,
    AeaPrivateKey,
    Cache,
}
enum Event {
    Scan(Result<Vec<DeviceInfo>, String>),
    Host(Result<Option<drivers::HostStatus>, String>),
    Progress(u64, progress::Event),
    Finished(u64, Completion),
    Firmware(u64, Result<catalog::Release, String>),
    Picked(Picker, Option<PathBuf>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Restore,
    Journal,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    Neutral,
    Success,
    Error,
}

struct Notice {
    title: String,
    detail: String,
    outcome: Option<Outcome>,
    journal_error: Option<String>,
    tone: Tone,
    expires_at: Option<Instant>,
}
struct Confirmation {
    action: Action,
    ecid: u64,
    accepted: bool,
}

impl Confirmation {
    fn ready(&self, target: Option<&DeviceInfo>) -> bool {
        self.accepted && target.is_some_and(|d| d.ecid == self.ecid && d.mode.can_restore())
    }
}

impl Notice {
    fn detail_text(&self) -> String {
        let mut detail = tr(&self.detail);
        if let Some(Outcome::Downloaded { path, .. }) = &self.outcome {
            detail.push_str(&path.display().to_string());
        }
        if let Some(Outcome::Verified(summary)) = &self.outcome {
            if let Some((version, build)) = &summary.version_build {
                detail.push_str(&trf("Version {}, build {}", &[version, build]));
                detail.push('\n');
            }
            detail.push_str(&trf(
                "Files {files}, manifest digests {digests}, CRC only {crc}",
                &[
                    &summary.entries.to_string(),
                    &summary.digests.to_string(),
                    &summary.crc_only.to_string(),
                ],
            ));
            if summary.checksum_verified {
                detail.push('\n');
                detail.push_str(&tr("Archive checksum matches."));
            } else if summary.crc_only > 0 {
                detail.push('\n');
                detail.push_str(&tr("Enter a trusted checksum to check the entire archive."));
            }
            if summary.unchecked_aea > 0 {
                detail.push('\n');
                detail.push_str(&trf(
                    "AEA files with unchecked content: {}",
                    &[&summary.unchecked_aea.to_string()],
                ));
            }
            if summary.incomplete_im4m > 0 {
                detail.push('\n');
                detail.push_str(&trf(
                    "IM4M tickets with incomplete checks: {}",
                    &[&summary.incomplete_im4m.to_string()],
                ));
            }
            detail.push('\n');
            detail.push_str(&tr("Apple ticket signatures were not authenticated."));
        }
        if let Some(Outcome::Planned { plan, .. }) = &self.outcome {
            let id = &plan.identity;
            if let (Some(version), Some(build)) = (&plan.firmware.version, &plan.firmware.build) {
                detail.push_str(&trf("Version {}, build {}", &[version, build]));
                detail.push('\n');
            }
            let behavior = tr(if id.restore_behavior == "Update" {
                "Revive"
            } else {
                "Full restore"
            });
            detail.push_str(&format!(
                "[{}] {}, {}, OS {}\n",
                id.index,
                id.device_class,
                behavior,
                human_bytes(plan.filesystem_bytes)
            ));
            detail.push_str(&tr("Boot components checked."));
            if plan.port_controller_checked {
                detail.push('\n');
                detail.push_str(&tr(
                    "USB controller firmware checked. SoC compatibility is still pending.",
                ));
            } else if !plan.hardware_checked {
                detail.push('\n');
                detail.push_str(&tr("Hardware compatibility was not checked."));
            }
            detail.push('\n');
            if let Some(checks) = &plan.filesystem_checks {
                let incomplete = checks.iter().filter(|file| file.incomplete()).count();
                detail.push_str(&trf(
                    "OS images {files}, incomplete checks {partial}",
                    &[&checks.len().to_string(), &incomplete.to_string()],
                ));
                if checks
                    .iter()
                    .any(|file| file.aea.as_ref().is_some_and(|aea| !aea.content_verified))
                {
                    detail.push('\n');
                    detail.push_str(&tr(
                        "AEA content was not checked. See the report for the reason.",
                    ));
                }
            } else {
                detail.push_str(&tr("OS images were not scanned."));
            }
        }
        if let Some(name) = self.outcome.as_ref().and_then(Outcome::report) {
            detail.push('\n');
            detail.push_str(&match name {
                Some(name) => trf("Report saved in the logs folder as {}", &[name]),
                None => tr("Could not save the verification report. See the journal for details."),
            });
        }
        if let Some(error) = &self.journal_error {
            if !detail.is_empty() {
                detail.push(' ');
            }
            detail.push_str(&trf(
                "Disk journal incomplete: {error}. Recent history is available in this window.",
                &[error],
            ));
        }
        detail
    }
}

fn human_bytes(bytes: u64) -> String {
    let (number, unit) = zalivka::progress::byte_parts(bytes);
    let template = match unit {
        "GiB" => "{:.2} GiB",
        "MiB" => "{:.1} MiB",
        "KiB" => "{:.1} KiB",
        _ => "{bytes} B",
    };
    trf(template, &[&number])
}

fn transfer_stage(stage: &str) -> String {
    for (prefix, template) in
        [("Verifying ", "Verifying {name}"), ("Transferring ", "Transferring {name}")]
    {
        if let Some(name) = stage.strip_prefix(prefix) {
            return trf(template, &[name]);
        }
    }
    tr(stage)
}

fn elapsed_text(seconds: u64) -> String {
    format!("{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

// Nonces can change on each USB scan without changing the restore target.
fn device_key(device: &DeviceInfo) -> (u64, u32, u32, Mode) {
    (device.ecid, device.chip_id, device.board_id, device.mode)
}

struct FirmwareSelection {
    device: (u64, u32, u32, Mode),
    release: Option<Result<catalog::Release, String>>,
}

struct App {
    localization: zalivka::localization::Localizer,
    setup: Setup,
    saved_cache: String,
    devices: Vec<DeviceInfo>,
    firmware: Option<FirmwareSelection>,
    firmware_request: u64,
    scanning: bool,
    checking_host: bool,
    scan_error: Option<String>,
    host: Result<Option<drivers::HostStatus>, String>,
    windows_reboot_required: bool,
    last_scan: Instant,
    usb_events: Option<usb::DeviceEvents>,
    usb_scan_pending: bool,
    usb_retry_until: Option<Instant>,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    next_job: u64,
    job: Option<Job>,
    logs: VecDeque<Record>,
    log_details: bool,
    log_path: Option<PathBuf>,
    notice: Option<Notice>,
    page: Page,
    picking: bool,
    should_close: bool,
    last_job_paint: Instant,
    confirmation: Option<Confirmation>,
}

impl App {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let saved_cache = zalivka::storage::config_directory()
            .map(|dir| Setup::load_cache(&dir))
            .unwrap_or_default();
        Self {
            localization: zalivka::localization::Localizer::load(),
            setup: Setup {
                cache: saved_cache.clone(),
                ..Setup::default()
            },
            saved_cache,
            devices: vec![],
            firmware: None,
            firmware_request: 0,
            scanning: false,
            checking_host: false,
            scan_error: None,
            host: Ok(None),
            windows_reboot_required: false,
            last_scan: Instant::now(),
            usb_events: None,
            usb_scan_pending: true,
            usb_retry_until: None,
            tx,
            rx,
            next_job: 0,
            job: None,
            logs: VecDeque::new(),
            log_details: false,
            log_path: None,
            notice: None,
            page: Page::Restore,
            picking: false,
            should_close: false,
            last_job_paint: Instant::now(),
            confirmation: None,
        }
    }

    fn dialog_open(&self) -> bool {
        self.picking || self.confirmation.is_some() || self.setup.plan.is_some()
    }

    fn target(&self) -> Option<&DeviceInfo> {
        self.selected_device().ok().flatten()
    }

    fn preview_device(&self) -> Option<&DeviceInfo> {
        // A newly connected Mac can be previewed without changing the restore target.
        match self.devices.as_slice() {
            [only] => Some(only),
            _ => self.target(),
        }
    }

    fn preview_model(&self) -> Option<MacModel> {
        self.preview_device().and_then(mac_images::identify)
    }

    fn selected_device(&self) -> Result<Option<&DeviceInfo>, &'static str> {
        let Some(ecid) = self.setup.ecid else {
            return Ok(None);
        };
        let mut matches = self.devices.iter().filter(|d| d.ecid == ecid);
        let first = matches.next();
        if matches.next().is_some() {
            return Err("Multiple devices report the selected ECID. Disconnect the extra device.");
        }
        Ok(first)
    }

    fn blocked_reason(&self) -> Option<&'static str> {
        let target = match self.selected_device() {
            Err(reason) => return Some(reason),
            Ok(target) => target,
        };
        if self.windows_reboot_required {
            return Some("Restart Windows after installing the driver");
        }
        match &self.host {
            Err(_) => Some("Could not check Windows readiness"),
            Ok(Some(host)) => host.blocking_reason(),
            Ok(None) if cfg!(windows) => Some("Checking Windows readiness"),
            Ok(None) => None,
        }
        .or_else(|| match target {
            None if self.scan_error.is_some() => Some("Could not check USB"),
            None if self.devices.is_empty() => Some("Connect a Mac in DFU mode"),
            None => Some("Select a Mac"),
            Some(device) if !device.mode.can_restore() => Some("Put the Mac in DFU mode"),
            Some(_) if self.setup.use_local_ipsw && self.setup.local_file().is_err() => {
                Some("Select an IPSW file")
            }
            Some(_) if !self.setup.use_local_ipsw => self.firmware_blocked(),
            Some(_) => None,
        })
    }

    fn error(&mut self, title: impl Into<String>, error: impl std::fmt::Display) {
        self.notice = Some(Notice {
            title: title.into(),
            detail: error.to_string(),
            outcome: None,
            journal_error: None,
            tone: Tone::Error,
            expires_at: None,
        });
    }

    fn journal_records(&self, details: bool) -> impl DoubleEndedIterator<Item = &Record> {
        self.logs
            .iter()
            .filter(move |record| details || record.level >= Level::Info)
    }

    fn journal_text(&self, details: bool) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        for record in self.journal_records(details) {
            if !text.is_empty() {
                text.push('\n');
            }
            write!(text, "{record}").expect("writing to a String");
        }
        text
    }

    fn journal_error(&mut self, error: Option<&str>) {
        if self.log_path.is_some()
            && let Some(error) = error
        {
            self.log_path = None;
            self.error(
                "The disk journal is incomplete",
                format!("{error}. You can copy the recent journal history from this window."),
            );
            self.page = Page::Journal;
        }
    }

    fn background(
        &self,
        name: &str,
        task: impl FnOnce() -> Event + Send + 'static,
    ) -> std::io::Result<()> {
        let tx = self.tx.clone();
        std::thread::Builder::new()
            .name(format!("zalivka-{name}"))
            .spawn(move || {
                let _ = tx.send(task());
            })
            .map(|_| ())
    }

    fn detect(&mut self) {
        if self.scanning || self.job.is_some() {
            return;
        }
        self.scanning = true;
        self.usb_scan_pending = false;
        self.last_scan = Instant::now();
        if let Err(e) =
            self.background("detect", || Event::Scan(usb::detect().map_err(|e| format!("{e:#}"))))
        {
            self.apply_event(Event::Scan(Err(e.to_string())));
        }
        // DriverStore enumeration can be slow. Publish USB results independently
        // and keep at most one readiness check in flight across repeated scans.
        if cfg!(windows) && !self.checking_host {
            self.checking_host = true;
            if let Err(error) = self.background("host", || {
                Event::Host(drivers::host_status().map_err(|e| format!("{e:#}")))
            }) {
                self.checking_host = false;
                self.host = Err(error.to_string());
            }
        }
    }

    // GPUI drives this on its timer. Drain worker events each tick even if painting
    // progress less often; a completion or an expired notification updates immediately.
    fn tick(&mut self) -> bool {
        let page = self.page;
        let mut changed = self.poll();
        if self.should_close {
            return true;
        }
        let expired = self
            .notice
            .as_ref()
            .and_then(|notice| notice.expires_at)
            .is_some_and(|deadline| Instant::now() >= deadline);
        if expired {
            self.notice = None;
        }
        if self.job.is_some() {
            if self.page != page || expired || self.last_job_paint.elapsed() >= UI_REFRESH_INTERVAL
            {
                self.last_job_paint = Instant::now();
                return true;
            }
            return false;
        }

        // Subscribe before enumeration so an arrival during the scan is not lost.
        let events = self.usb_events.get_or_insert_with(usb::DeviceEvents::new);
        if events.poll(Waker::noop()) {
            self.usb_scan_pending = true;
            self.usb_retry_until = Some(Instant::now() + Duration::from_secs(5));
        }
        if !self.picking && !self.scanning {
            if self.usb_scan_pending || self.last_scan.elapsed() >= self.scan_interval() {
                self.detect();
                changed = true;
            } else if !self.setup.use_local_ipsw {
                changed |= self.refresh_firmware(false);
            }
        }
        changed || expired
    }

    fn scan_interval(&self) -> Duration {
        if self.usb_retry_until.is_some_and(|until| Instant::now() < until) {
            USB_RETRY_INTERVAL
        } else if self.usb_events.as_ref().is_some_and(usb::DeviceEvents::available)
            && self.scan_error.is_none()
        {
            IDLE_SCAN_INTERVAL
        } else {
            SCAN_INTERVAL
        }
    }

    fn selected_firmware(&self) -> Option<&Result<catalog::Release, String>> {
        let firmware = self.firmware.as_ref()?;
        if firmware.device != device_key(self.target()?) {
            return None;
        }
        firmware.release.as_ref()
    }

    fn firmware_blocked(&self) -> Option<&'static str> {
        match self.selected_firmware() {
            None => Some("Finding firmware…"),
            Some(Err(_)) => Some("Could not find compatible firmware"),
            Some(Ok(_)) => None,
        }
    }

    fn refresh_firmware(&mut self, retry: bool) -> bool {
        if self.job.is_some() {
            return false;
        }
        let Some(device) = self.target() else {
            return self.firmware.take().is_some();
        };
        let key = device_key(device);
        if !retry && self.firmware.as_ref().is_some_and(|firmware| firmware.device == key) {
            return false;
        }
        let device = device.clone();
        self.confirmation = None;
        self.firmware_request += 1;
        let request = self.firmware_request;
        let result = self.background("firmware", move || {
            Event::Firmware(request, catalog::latest(&device).map_err(|e| format!("{e:#}")))
        });
        self.firmware = Some(FirmwareSelection {
            device: key,
            release: result.err().map(|error| Err(error.to_string())),
        });
        true
    }

    fn pick(&mut self, picker: Picker) {
        if self.picking || self.job.is_some() || self.confirmation.is_some() {
            return;
        }
        self.picking = true;
        let _language = self.localization.enter();
        let title = tr(match picker {
            Picker::Firmware => "Select firmware",
            Picker::AeaPrivateKey => "AEA private key (PKCS#8 PEM)",
            Picker::Cache => "Firmware folder",
        });
        if let Err(e) = self.background("file", move || {
            let dialog = rfd::FileDialog::new().set_title(&title);
            let path = match picker {
                Picker::Firmware => dialog.add_filter("Apple IPSW", &["ipsw"]).pick_file(),
                Picker::AeaPrivateKey => dialog.add_filter("PEM", &["pem", "key"]).pick_file(),
                Picker::Cache => dialog.pick_folder(),
            };
            Event::Picked(picker, path)
        }) {
            self.picking = false;
            self.error("Could not open the file picker", e);
        }
    }

    fn open_firmware_folder(&self) -> Result<()> {
        if self.setup.use_local_ipsw
            && let Ok(path) = self.setup.local_file()
        {
            let path = std::path::absolute(path)?;
            return zalivka::platform::open_directory(
                path.parent().context("missing IPSW folder")?,
            );
        }
        let directory = self
            .setup
            .cache_directory()
            .map_or_else(catalog::cache_directory, |path| Ok(path.to_owned()))?;
        std::fs::create_dir_all(&directory).context("creating firmware directory")?;
        let directory = std::path::absolute(directory).context("locating firmware directory")?;
        zalivka::platform::open_directory(&directory)
    }

    fn open_logs_folder(&mut self) {
        if let Err(error) = zalivka::storage::log_directory()
            .and_then(|directory| zalivka::platform::open_directory(&directory))
        {
            self.error("Could not open the logs folder", format!("{error:#}"));
        }
    }

    fn select_download(&mut self) {
        if self.job.is_some() || self.dialog_open() {
            return;
        }
        let Some(Outcome::Downloaded { path, sha1 }) =
            self.notice.as_ref().and_then(|notice| notice.outcome.as_ref())
        else {
            return;
        };
        // The same filename can now point at another archive. Carry over
        // only the catalog checksum from the completed job.
        self.setup.set_path(Picker::Firmware, path);
        self.setup.verification = setup::VerificationOptions {
            checksum: sha1
                .as_ref()
                .map(|hash| base16ct::lower::encode_string(hash))
                .unwrap_or_default(),
            ..Default::default()
        };
        self.notice = None;
    }

    fn save_cache(&mut self) {
        if self.setup.cache.trim() != self.saved_cache {
            match zalivka::storage::config_directory().and_then(|dir| self.setup.save_cache(&dir)) {
                Ok(()) => self.saved_cache = self.setup.cache.trim().to_owned(),
                Err(error) => self.error("Could not save the firmware folder", error),
            }
        }
    }

    fn select_device(&mut self, ecid: u64) {
        if self.job.is_some() || self.setup.ecid == Some(ecid) {
            return;
        }
        self.setup.ecid = Some(ecid);
        self.confirmation = None;
        self.firmware = None;
    }

    fn set_local_ipsw(&mut self, local: bool) {
        if self.job.is_some() || self.setup.use_local_ipsw == local {
            return;
        }
        self.setup.use_local_ipsw = local;
        self.confirmation = None;
    }

    fn stop(&mut self) {
        if let Some(job) = &self.job
            && let Err(error) = job.stop()
        {
            self.error("Could not stop the operation", error);
        }
    }

    fn request_close(&mut self) -> bool {
        let Some(job) = &mut self.job else {
            return true;
        };
        // Wait for buffered writes and the final journal entry before exiting.
        if job.can_stop() {
            job.close_when_done = true;
            if job.completion.is_none() {
                job.context.cancel();
            }
        } else {
            self.notice = Some(Notice {
                title: "Operation still in progress".into(),
                detail: "Wait for the operation to finish before closing this window.".into(),
                outcome: None,
                journal_error: None,
                tone: Tone::Neutral,
                expires_at: Some(Instant::now() + NOTICE_LIFETIME),
            });
        }
        false
    }

    fn request_confirmation(&mut self, action: Action) {
        if !action.writes_device()
            || self.job.is_some()
            || self.picking
            || self.setup.plan.is_some()
        {
            return;
        }
        if let Some(reason) = self.blocked_reason() {
            self.error("Operation unavailable", reason);
            return;
        }
        if let Some(target) = self.target() {
            self.confirmation = Some(Confirmation {
                action,
                ecid: target.ecid,
                accepted: false,
            });
        }
    }

    fn confirm(&mut self) {
        if let Some(pending) = &self.confirmation
            && pending.ready(self.target())
        {
            self.start(pending.action);
        }
    }

    fn start(&mut self, action: Action) {
        if self.job.is_some()
            || self.picking
            || (self.confirmation.is_some() && !action.writes_device())
            || (self.setup.plan.is_some() && action != Action::Plan)
        {
            return;
        }
        let blocked = match action {
            Action::Download => match self.selected_device() {
                Err(reason) => Some(reason),
                Ok(None) => Some("Select a Mac"),
                Ok(Some(_)) => self.firmware_blocked(),
            },
            Action::Plan => self.setup.plan.as_ref().and_then(|plan| {
                let connected = self.target().filter(|d| d.mode.can_restore()).map(|d| d.ecid);
                plan.blocked_reason(connected)
            }),
            _ if action.writes_device() => self.blocked_reason(),
            _ => None,
        };
        if let Some(reason) = blocked {
            self.error("Operation unavailable", reason);
            return;
        }
        // The confirmation is single-use and bound to the selected device and action.
        if action.writes_device()
            && !self
                .confirmation
                .take()
                .is_some_and(|pending| pending.action == action && pending.ready(self.target()))
        {
            return;
        }
        self.next_job += 1;
        let id = self.next_job;
        // Close the picker even if spawning fails, so the error is visible.
        let plan = self.setup.plan.take();
        let use_keys = action == Action::Verify
            || (action == Action::Plan && plan.as_ref().is_some_and(|p| p.filesystems));
        let setup = Setup {
            ecid: self.setup.ecid,
            use_local_ipsw: self.setup.use_local_ipsw,
            ipsw: self.setup.ipsw.clone(),
            cache: self.setup.cache.clone(),
            verification: if use_keys {
                self.setup.verification.clone()
            } else {
                Default::default()
            },
            plan,
            release: self.selected_firmware().and_then(|result| result.as_ref().ok()).cloned(),
        };
        match Job::spawn(id, action, setup, &self.tx, self.windows_reboot_required) {
            Ok((job, path)) => {
                if use_keys {
                    self.setup.verification.aea_key.clear();
                }
                self.logs.clear();
                self.log_path = Some(path);
                self.notice = None;
                self.last_job_paint = Instant::now();
                self.job = Some(job);
                self.collect_job_logs();
            }
            Err(e) => self.error("Could not start the operation", format!("{e:#}")),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/gui.rs"]
mod tests;
