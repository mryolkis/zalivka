//! Apply background events and finish jobs only after their logs are drained.
use super::{App, Event, Outcome, Page, Tone, device_key, push_log};
use std::time::Instant;
use zalivka::progress;

impl App {
    pub(super) fn collect_job_logs(&mut self) -> bool {
        if let Some(job) = &mut self.job {
            let Some((lines, error)) = job.pending_logs() else {
                return false;
            };
            if !lines.is_empty() {
                job.last_activity = Instant::now();
            }
            for line in lines {
                push_log(&mut self.logs, line);
            }
            self.journal_error(error.as_deref());
        }
        true
    }

    pub(super) fn poll(&mut self) -> bool {
        // Leave time for input and rendering during a burst of worker events.
        let mut changed = false;
        for _ in 0..256 {
            let Ok(event) = self.rx.try_recv() else { break };
            self.apply_event(event);
            changed = true;
        }
        if !self.collect_job_logs() {
            return changed;
        }
        let Some(job) = &mut self.job else {
            return changed;
        };
        let Some(completion) = &mut job.completion else {
            return changed;
        };
        self.windows_reboot_required |= completion.reboot_required;
        if completion.success && job.action == super::Action::EnterDfu {
            self.setup.ecid = None;
            self.firmware = None;
        }
        // Keep Some until the job drops so it doesn't cancel a finished operation.
        let notice = std::mem::take(completion).into_notice(job.action);
        self.should_close = job.close_when_done;
        self.job = None;
        self.journal_error(notice.journal_error.as_deref());
        if notice.tone == Tone::Error {
            self.page = Page::Journal;
        }
        if let Some(Outcome::Inspected(mut selection)) = notice.outcome {
            if let Some(target) = self.target().filter(|device| device.mode.can_restore()) {
                selection.target = Some(crate::cli::PlanTarget::Device(target.ecid));
            }
            self.setup.plan = Some(selection);
            if notice.journal_error.is_none() {
                self.notice = None;
            }
        } else {
            self.notice = Some(notice);
        }
        self.usb_scan_pending = true;
        true
    }

    pub(super) fn apply_event(&mut self, event: Event) {
        match event {
            Event::Host(host) => {
                self.checking_host = false;
                self.host = host;
            }
            Event::Scan(devices) => {
                self.scanning = false;
                let before = self.target().map(device_key);
                match devices {
                    Ok(devices) => {
                        if let [device] = devices.as_slice() {
                            self.setup.ecid.get_or_insert(device.ecid);
                        }
                        self.devices = devices;
                        self.scan_error = None;
                    }
                    Err(e) => {
                        self.devices.clear();
                        self.scan_error = Some(e);
                    }
                }
                if before != self.target().map(device_key) {
                    self.confirmation = None;
                    self.firmware = None;
                }
            }
            Event::Firmware(request, release) => {
                if request != self.firmware_request {
                    return;
                }
                let target = self.target().map(device_key);
                let Some(firmware) = &mut self.firmware else {
                    return;
                };
                if !self.setup.use_local_ipsw {
                    self.confirmation = None;
                }
                if Some(firmware.device) == target {
                    firmware.release = Some(release);
                } else {
                    self.firmware = None;
                }
            }
            Event::Progress(id, event) => {
                if let Some(job) = self.job.as_mut().filter(|job| job.id == id) {
                    if matches!(event, progress::Event::RebootRequired) {
                        self.windows_reboot_required = true;
                    }
                    job.progress(event);
                }
            }
            Event::Finished(id, completion) => {
                if let Some(job) = self.job.as_mut().filter(|job| job.id == id) {
                    job.completion.get_or_insert(completion);
                }
            }
            Event::Picked(picker, path) => {
                self.picking = false;
                if let Some(path) = path {
                    self.confirmation = None;
                    self.setup.set_path(picker, &path);
                }
            }
        }
    }
}
