//! Apply background events and finish jobs only after their logs are drained.
use super::theme::Tone;
use super::worker::Output;
use super::{App, Event, SCAN_INTERVAL, UI_REFRESH_INTERVAL};
use eframe::egui;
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
                self.journal_line(line);
            }
            self.journal_error(error.as_deref());
        }
        true
    }

    pub(super) fn poll(&mut self, ctx: &egui::Context) {
        // Leave time for rendering and input even during a burst of log records.
        const BATCH_SIZE: usize = 256;
        for index in 0..BATCH_SIZE {
            let Ok(event) = self.rx.try_recv() else { break };
            // This frame already displays the events it consumes. Schedule
            // another only when a full batch may have left queued events.
            if index + 1 == BATCH_SIZE {
                ctx.request_repaint_after(UI_REFRESH_INTERVAL);
            }
            self.apply_event(event);
        }
        if !self.collect_job_logs() {
            return;
        }
        let Some(job) = &self.job else { return };
        let Some(completion) = &job.completion else {
            return;
        };
        self.windows_reboot_required |= completion.reboot_required;
        if completion.success && job.action == super::Action::EnterDfu {
            self.setup.ecid.clear();
            self.firmware = None;
        }
        let notice = completion.notice(job.action);
        self.job = None;
        self.journal_error(notice.journal_error.as_deref());
        if notice.tone == Tone::Error {
            self.journal_open = true;
        }
        self.notice = Some(notice);
        self.last_scan = Instant::now() - SCAN_INTERVAL;
        self.usb_scan_pending = true;
    }

    fn apply_event(&mut self, event: Event) {
        match event {
            Event::Host(host) => {
                self.checking_host = false;
                self.host = host;
            }
            Event::Scan(devices) => {
                self.scanning = false;
                match devices {
                    Ok(devices) => {
                        if self.setup.ecid.is_empty() && devices.len() == 1 {
                            self.setup.ecid = format!("{:016x}", devices[0].ecid);
                        }
                        self.devices = devices;
                        self.scan_error = None;
                    }
                    Err(e) => {
                        self.devices.clear();
                        self.scan_error = Some(e);
                    }
                }
                self.discard_stale_firmware();
            }
            Event::Firmware(request, release) => {
                if let Some(firmware) = &mut self.firmware
                    && firmware.request == request
                {
                    firmware.release = Some(release);
                    self.discard_stale_firmware();
                }
            }
            Event::Worker(id, output) => {
                let Some(job) = self.job.as_mut().filter(|job| job.id == id) else {
                    return;
                };
                if matches!(&output, Output::State(progress::Event::RebootRequired)) {
                    self.windows_reboot_required = true;
                }
                job.output(output);
            }
            Event::Picked(picker, path) => {
                self.picking = false;
                if let Some(path) = path {
                    self.setup.set_path(picker, &path);
                }
            }
        }
    }
}
