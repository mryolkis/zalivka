use super::*;
use std::{fs::File, path::Path};

#[path = "gui/firmware.rs"]
mod firmware_tests;
#[path = "gui/journal.rs"]
mod journal_tests;
#[path = "gui/progress.rs"]
mod progress_tests;
#[path = "gui/worker.rs"]
mod worker_tests;

fn english_app() -> App {
    let mut app = App::new();
    app.localization.select("en");
    app
}

fn running_app(action: Action) -> App {
    let mut app = english_app();
    app.job = Some(job(action));
    app
}

fn job(action: Action) -> Job {
    Job::new(
        7,
        action,
        progress::Context::new(|_| {}),
        std::sync::Arc::new(std::sync::Mutex::new(journal::Journal::new(
            tempfile::tempfile().unwrap(),
        ))),
    )
}

#[test]
fn byte_units_localize_in_the_gui_and_stay_english_in_logs() {
    let mut app = english_app();
    app.localization.select("ru");
    let _language = app.localization.enter();
    for (bytes, display, log) in [
        (1023, "1023 Б", "1023 B"),
        (1024, "1.0 КиБ", "1.0 KiB"),
        (1_572_864, "1.5 МиБ", "1.5 MiB"),
        (1_073_741_824, "1.00 ГиБ", "1.00 GiB"),
    ] {
        assert_eq!(human_bytes(bytes), display);
        assert_eq!(progress::human_bytes(bytes), log);
    }
}

#[test]
fn interface_languages_change_labels_while_diagnostics_remain_english() {
    for (language, settings, journal, language_label) in
        [("en", "Settings", "Journal", "Language"), ("ru", "Настройки", "Журнал", "Язык")]
    {
        let mut app = english_app();
        app.localization.select(language);
        let _language = app.localization.enter();
        push_log(&mut app.logs, Record::new(Level::Info, "proxy:auth", "Authentication complete"));
        assert_eq!(tr("Settings"), settings);
        assert_eq!(tr("Journal"), journal);
        assert_eq!(tr("Language"), language_label);
        assert!(app.journal_text(false).contains("Authentication complete"));
    }
}

#[test]
fn active_operations_drain_state_without_redrawing_every_tick() {
    let mut app = running_app(Action::Restore);
    let stage = "Reconnecting to the Mac";
    app.tx
        .send(Event::Progress(7, progress::Event::RestoreStage(stage)))
        .unwrap();
    app.last_job_paint = Instant::now();
    assert!(!app.tick());
    assert_eq!(app.job.as_ref().unwrap().phase(), stage);
    app.last_job_paint = Instant::now() - UI_REFRESH_INTERVAL;
    assert!(app.tick());
    assert!(!app.tick());
}

#[test]
fn scanning_devices_does_not_start_a_continuous_animation() {
    let mut app = english_app();
    app.scanning = true;
    assert!(!app.tick());
    assert!(!app.tick());
}

#[test]
fn hotplug_during_a_scan_remains_pending_after_its_old_result() {
    let mut app = english_app();
    app.scanning = true;
    app.usb_scan_pending = true;
    app.detect();
    assert!(app.usb_scan_pending, "an in-flight scan must not consume a new USB event");
    app.tx.send(Event::Scan(Ok(vec![]))).unwrap();
    app.poll();
    assert!(!app.scanning);
    assert!(app.usb_scan_pending, "the next scan must observe the USB change");
}

#[test]
fn hotplug_retries_cover_interface_startup_then_restore_the_fallback_interval() {
    let mut app = english_app();
    assert_eq!(app.scan_interval(), SCAN_INTERVAL);
    app.usb_retry_until = Some(Instant::now() + Duration::from_secs(5));
    assert_eq!(app.scan_interval(), USB_RETRY_INTERVAL);
    app.usb_retry_until = Some(Instant::now() - Duration::from_secs(1));
    assert_eq!(app.scan_interval(), SCAN_INTERVAL);
    app.scan_error = Some("interface not ready".into());
    assert_eq!(app.scan_interval(), SCAN_INTERVAL);
}

fn send_worker(app: &mut App, event: progress::Event) {
    if let progress::Event::Log(record) = event {
        let job = app.job.as_ref().unwrap();
        let mut journal = job.journal.lock().unwrap();
        journal.record(record);
        journal.flush();
    } else {
        app.tx.send(Event::Progress(7, event)).unwrap();
    }
    app.poll();
}

fn report_progress(app: &mut App, operation: u64, progress: i64) {
    send_worker(app, progress::Event::OperationProgress { operation, progress });
}

fn overall(app: &App) -> Option<f32> {
    app.job.as_ref().unwrap().overall_fraction
}

fn reboot_completion(success: bool) -> worker::Completion {
    worker::Completion {
        success,
        reboot_required: true,
        ..Default::default()
    }
}

fn finished(id: u64, success: bool) -> Event {
    Event::Finished(id, worker::Completion { success, ..Default::default() })
}

fn connect_worker(app: &mut App) -> std::sync::Arc<std::sync::Mutex<worker::Completion>> {
    let job = app.job.as_mut().unwrap();
    let (context, completion) =
        Job::worker_context(job.id, &job.journal, &app.tx, app.windows_reboot_required).unwrap();
    if job.context.cancelled() {
        context.cancel();
    }
    job.context = context;
    completion
}

fn finish_worker(app: &mut App, completion: worker::Completion) {
    let job = app.job.as_ref().unwrap();
    let completion = completion.finish(job.action, job.started, &job.context, &job.journal);
    app.tx.send(Event::Finished(job.id, completion)).unwrap();
}

fn record_completion(app: &mut App, success: bool) {
    let state = connect_worker(app);
    let mut completion = std::mem::take(&mut *state.lock().unwrap());
    completion.success = success;
    finish_worker(app, completion);
}

#[test]
fn firmware_folder_persists_without_recording_credentials_or_local_selections() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Setup::load_cache(dir.path()).is_empty());
    let mut setup = Setup {
        ipsw: "selected.ipsw".into(),
        ..Default::default()
    };
    setup.verification.aea_key = "01".repeat(32);
    setup.verification.online = true;
    setup.set_path(Picker::Cache, Path::new("Мои прошивки"));
    setup.save_cache(dir.path()).unwrap();
    assert_eq!(Setup::load_cache(dir.path()), "Мои прошивки");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    setup.cache.clear();
    setup.save_cache(dir.path()).unwrap();
    assert!(Setup::load_cache(dir.path()).is_empty());
}

fn ready_host() -> drivers::HostStatus {
    drivers::HostStatus {
        apple_service_installed: false,
        apple_service_running: false,
        apple_driver_installed: true,
        apple_kis_driver_installed: true,
        compatible_usb_driver: false,
    }
}

fn device(ecid: u64, mode: Mode) -> DeviceInfo {
    DeviceInfo {
        ecid,
        chip_id: 0x8103,
        board_id: 0x26,
        security_domain: Some(1),
        iboot_flags: Some(0),
        chip_fuse_mode: Some(3),
        mode,
        serial: String::new(),
        ap_nonce: vec![],
        sep_nonce: vec![],
    }
}

#[test]
fn erase_confirmation_is_bound_to_target_and_explicit_consent() {
    let mut p = Confirmation {
        action: Action::Restore,
        ecid: 42,
        accepted: false,
    };
    assert!(!p.ready(Some(&device(42, Mode::Dfu))));
    p.accepted = true;
    assert!(p.ready(Some(&device(42, Mode::PortDfu))));
    assert!(p.ready(Some(&device(42, Mode::Dfu))));
    assert!(!p.ready(Some(&device(43, Mode::Dfu))));
    assert!(!p.ready(Some(&device(42, Mode::Recovery))));
    assert!(!p.ready(None));
    p.action = Action::Revive;
    assert!(p.ready(Some(&device(42, Mode::Dfu))));
}

#[test]
fn gui_restore_options_keep_the_ecid_and_transcript_without_authorization_files() {
    let setup = Setup {
        ecid: Some(42),
        cache: "cache".into(),
        ..Setup::default()
    };
    let options = setup.restore_options(Path::new("run.jsonl")).unwrap();
    assert!(options.ipsw.is_none());
    assert_eq!(options.ecid, 42);
    assert_eq!(options.firmware_dir.as_deref(), Some(Path::new("cache")));
    assert_eq!(options.transcript.as_deref(), Some(Path::new("run.jsonl")));
    assert!(options.authorization_tokens.is_none());
    assert!(options.apple_connect_data.is_none());
    for action in [
        Action::Doctor,
        Action::PrepareWindows,
        Action::ResetDrivers,
        Action::InstallUdev,
    ] {
        Setup::default().validate(action).unwrap();
    }
}

#[test]
fn download_and_writes_require_a_nonzero_device_id() {
    for ecid in [None, Some(0)] {
        let setup = Setup { ecid, ..Default::default() };
        for action in [Action::Download, Action::Revive, Action::Restore] {
            assert!(setup.validate(action).is_err());
        }
        assert!(setup.restore_options(Path::new("run.jsonl")).is_err());
    }
}

#[test]
fn selected_release_is_carried_into_automatic_restore_but_not_local_restore() {
    let file = tempfile::Builder::new().suffix(".ipsw").tempfile().unwrap();
    let release = selected_release();
    let mut setup = Setup {
        ecid: Some(42),
        release: Some(release.clone()),
        ipsw: file.path().display().to_string(),
        ..Setup::default()
    };
    assert_eq!(setup.restore_options(Path::new("run.jsonl")).unwrap().release, Some(release));
    setup.use_local_ipsw = true;
    assert!(setup.restore_options(Path::new("run.jsonl")).unwrap().release.is_none());
}

#[test]
fn udev_setup_needs_no_mac_and_keeps_the_administrator_prompt_until_completion() {
    let operation = job(Action::InstallUdev);
    assert!(operation.action.requires_admin());
    assert!(!operation.action.writes_device());
    assert!(!operation.can_stop());
    assert_eq!(operation.phase(), "Approve the Linux administrator prompt");
    let completion = worker::Completion { success: true, ..Default::default() };
    let notice = completion.into_notice(Action::InstallUdev);
    assert_eq!(notice.title, "USB access configured");
    assert_eq!(notice.detail, "Reconnect the USB cable to apply the new access rules.");
    assert_eq!(notice.tone, Tone::Success);
    assert!(notice.expires_at.is_some());
}

#[test]
fn local_firmware_is_required_and_has_no_cache_option() {
    let file = tempfile::Builder::new().suffix(".IPSW").tempfile().unwrap();
    let mut setup = Setup {
        use_local_ipsw: true,
        ecid: Some(42),
        ipsw: file.path().display().to_string(),
        cache: "cache".into(),
        ..Setup::default()
    };
    let options = setup.restore_options(Path::new("run.jsonl")).unwrap();
    assert_eq!(options.ipsw.as_deref(), Some(file.path()));
    assert!(options.firmware_dir.is_none());
    setup.ipsw = "missing.ipsw".into();
    assert!(setup.validate(Action::Revive).is_err());
    assert!(setup.validate(Action::Verify).is_err());
}

#[test]
fn disconnected_or_recovery_target_blocks_a_write() {
    let mut app = english_app();
    app.host = Ok(Some(ready_host()));
    app.setup.ecid = Some(42);
    assert!(app.blocked_reason().is_some());
    app.devices.push(device(42, Mode::Recovery));
    assert!(app.blocked_reason().is_some());
    app.devices[0].mode = Mode::Dfu;
    assert_eq!(app.blocked_reason(), Some("Finding firmware…"));
    set_selected_release(&mut app);
    assert!(app.blocked_reason().is_none());
    app.setup.use_local_ipsw = true;
    assert!(app.blocked_reason().is_some());
}

#[test]
fn duplicate_ecids_block_download_and_device_actions_even_with_a_cached_release() {
    let mut app = english_app();
    app.setup.ecid = Some(42);
    let first = device(42, Mode::Dfu);
    app.devices.push(first.clone());
    set_selected_release(&mut app);
    app.apply_event(Event::Scan(Ok(vec![first.clone(), device(42, Mode::PortDfu)])));
    assert!(app.target().is_none());
    assert!(app.firmware.is_none());
    for action in [Action::Download, Action::Revive, Action::Restore] {
        app.start(action);
        assert!(app.job.is_none());
        assert_eq!(
            app.notice.as_ref().unwrap().detail,
            "Multiple devices report the selected ECID. Disconnect the extra device."
        );
    }
    app.apply_event(Event::Scan(Ok(vec![first])));
    assert_eq!(app.target().unwrap().ecid, 42);
}

#[test]
fn windows_conflicts_and_failed_checks_block_restore_before_worker_start() {
    let mut app = english_app();
    app.setup.ecid = Some(42);
    app.devices.push(device(42, Mode::Dfu));
    let host = drivers::HostStatus {
        apple_service_installed: true,
        apple_service_running: true,
        apple_driver_installed: true,
        apple_kis_driver_installed: true,
        compatible_usb_driver: false,
    };
    app.host = Ok(Some(host.clone()));
    app.start(Action::Revive);
    assert!(app.job.is_none());
    assert!(app.notice.as_ref().unwrap().detail.contains("Apple Mobile Device Service"));
    app.host = Ok(Some(drivers::HostStatus { apple_service_running: false, ..host }));
    set_selected_release(&mut app);
    assert!(app.blocked_reason().is_none());
    app.host = Err("service access denied".into());
    assert!(app.blocked_reason().is_some());
    app.windows_reboot_required = true;
    assert!(app.blocked_reason().unwrap().contains("Restart"));
}

#[test]
fn scan_results_keep_host_and_usb_failures_independent() {
    let mut app = english_app();
    app.scanning = true;
    app.checking_host = true;
    app.tx.send(Event::Scan(Ok(vec![device(42, Mode::Dfu)]))).unwrap();
    app.poll();
    assert!(!app.scanning);
    assert_eq!(app.target().unwrap().ecid, 42);
    assert!(app.scan_error.is_none());
    assert!(app.checking_host, "USB discovery must not wait for DriverStore");
    app.tx.send(Event::Host(Err("service access denied".into()))).unwrap();
    app.poll();
    assert!(!app.checking_host);
    assert_eq!(app.target().unwrap().ecid, 42);
    assert_eq!(app.host.as_ref().unwrap_err(), "service access denied");
    assert!(app.blocked_reason().is_some());

    app.scanning = true;
    app.checking_host = true;
    app.tx.send(Event::Host(Ok(None))).unwrap();
    app.poll();
    assert!(app.scanning, "readiness must not finish the USB scan");
    assert!(!app.checking_host);
    app.tx.send(Event::Scan(Err("USB access denied".into()))).unwrap();
    app.poll();
    assert!(!app.scanning);
    assert!(app.devices.is_empty());
    assert_eq!(app.scan_error.as_deref(), Some("USB access denied"));
    assert!(matches!(app.host, Ok(None)));
}

#[test]
fn distinguishes_scan_failure_from_an_empty_bus_or_a_pending_selection() {
    let mut app = english_app();
    app.host = Ok(Some(ready_host()));
    for (scan, reason) in [
        (Err("USB access denied".into()), "Could not check USB"),
        (Ok(vec![]), "Connect a Mac in DFU mode"),
        (Ok(vec![device(42, Mode::Dfu), device(43, Mode::Dfu)]), "Select a Mac"),
        (Ok(vec![device(42, Mode::Dfu)]), "Finding firmware…"),
    ] {
        app.apply_event(Event::Scan(scan));
        assert_eq!(app.blocked_reason(), Some(reason));
    }
}

#[test]
fn unsupported_dfu_modes_show_the_actual_reason_in_the_device_card() {
    for (mode, pid) in [("Port DFU", "05ac:f014"), ("KIS", "05ac:1881")] {
        let mut app = english_app();
        app.scanning = true;
        app.tx
            .send(Event::Scan(Err(format!("{mode} ({pid}) detected; transport not supported"))))
            .unwrap();
        app.poll();
        assert!(app.scan_error.as_deref().unwrap().contains(pid));
        assert!(app.blocked_reason().is_some());
        assert!(app.devices.is_empty());
    }
}

fn transfer(id: u64, stage: &str) -> progress::Update {
    progress::Update {
        id,
        stage: stage.into(),
        completed: 60,
        total: Some(100),
        bytes_per_second: 10.0,
        elapsed_seconds: 6.0,
        finished: false,
    }
}

fn selected_release() -> catalog::Release {
    catalog::Release {
        product_type: "MacBookAir10,1".into(),
        version: "26.0.1".into(),
        build: "25A362".into(),
        url: "https://updates.cdn-apple.com/restore.ipsw".into(),
        sha1: [0xab; 20],
    }
}

#[test]
fn entering_dfu_needs_no_ecid_or_firmware_and_keeps_the_macos_prompt_until_completion() {
    Setup::default().validate(Action::EnterDfu).unwrap();
    let operation = job(Action::EnterDfu);
    assert!(operation.action.requires_admin());
    assert!(!operation.action.writes_device());
    assert!(!operation.can_stop());
    assert_eq!(operation.phase(), "Approve the macOS administrator prompt");
    let completion = worker::Completion { success: true, ..Default::default() };
    let notice = completion.into_notice(Action::EnterDfu);
    assert_eq!(notice.title, "Mac entered DFU mode");
    assert_eq!(notice.tone, Tone::Success);
}

#[test]
fn dfu_completion_rescans_without_retaining_an_unrelated_ecid() {
    let mut app = english_app();
    app.usb_scan_pending = false;
    app.setup.ecid = Some(42);
    app.devices.push(device(42, Mode::Recovery));
    let mut operation = job(Action::EnterDfu);
    operation.progress(progress::Event::Checkpoint {
        name: "Waiting for DFU".into(),
        complete: false,
    });
    assert_eq!(operation.phase(), "Waiting for the Mac to enter DFU mode");
    app.job = Some(operation);
    app.apply_event(finished(7, true));
    app.poll();
    assert!(app.setup.ecid.is_none());
    assert!(app.firmware.is_none());
    assert!(app.usb_scan_pending);
}

#[test]
fn preview_follows_the_connected_mac_without_changing_the_restore_target() {
    let mut app = english_app();
    for (mode, ids, expected) in [
        (Mode::Dfu, "ECID:2a CPID:6030 BDID:04", Some("Mac15,6")),
        (Mode::PortDfu, "ECID:2b CPID:0022 BDID:2A813200", Some("Mac16,10")),
        (Mode::Recovery, "ECID:2c CPID:8012 BDID:0c", Some("MacBookPro15,2")),
        (Mode::Dfu, "ECID:2d CPID:6030 BDID:ff", None),
    ] {
        app.apply_event(Event::Scan(Ok(vec![DeviceInfo::parse(ids, mode).unwrap()])));
        assert_eq!(app.preview_model().map(|mac| mac.identifier), expected);
        assert_eq!(app.setup.ecid, Some(0x2a));
    }
}

#[test]
fn ordinary_notifications_expire_and_replacements_restart_the_timer() {
    let mut app = english_app();
    app.scanning = true;
    for action in [Action::Verify, Action::Doctor] {
        let before = Instant::now();
        app.job = Some(job(action));
        app.tx.send(finished(7, true)).unwrap();
        assert!(app.tick());
        let notice = app.notice.as_mut().unwrap();
        assert_eq!(notice.title, action.labels().completed);
        let deadline = notice.expires_at.unwrap();
        assert!(deadline >= before + Duration::from_secs(5));
        assert!(deadline <= Instant::now() + Duration::from_secs(5));
        notice.expires_at = Some(Instant::now());
    }

    assert!(app.tick());
    assert!(app.notice.is_none());
    app.error("Error", "Critical message");
    app.tick();
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.tone, Tone::Error);
    assert!(notice.expires_at.is_none());
}

#[test]
fn firmware_source_switches_without_a_device_or_job() {
    let mut app = english_app();
    for local in [true, false] {
        app.set_local_ipsw(local);
        assert_eq!(app.setup.use_local_ipsw, local);
        assert!(app.job.is_none());
        assert!(app.target().is_none());
    }
}

fn set_selected_release(app: &mut App) {
    app.firmware_request = 1;
    app.firmware = Some(FirmwareSelection {
        device: device_key(app.target().unwrap()),
        release: Some(Ok(selected_release())),
    });
}

fn app_with_release() -> App {
    let mut app = english_app();
    app.apply_event(Event::Scan(Ok(vec![device(42, Mode::Dfu)])));
    app.host = Ok(Some(ready_host()));
    set_selected_release(&mut app);
    app
}

#[test]
fn device_actions_require_confirmation_for_the_specific_operation() {
    for action in [Action::Revive, Action::Restore] {
        let mut app = app_with_release();
        app.request_confirmation(action);
        let pending = app.confirmation.as_ref().unwrap();
        assert_eq!(pending.action, action);
        assert_eq!(pending.ecid, 42);
        assert!(!pending.accepted);
        app.confirm();
        assert!(app.job.is_none());
        app.confirmation.as_mut().unwrap().accepted = true;
        let other = if action == Action::Revive {
            Action::Restore
        } else {
            Action::Revive
        };
        app.start(other);
        assert!(app.job.is_none());
        assert!(app.confirmation.is_none());
    }
}

#[test]
fn changing_device_mode_or_firmware_invalidates_consent() {
    let pending = || {
        let mut app = app_with_release();
        app.request_confirmation(Action::Restore);
        app.confirmation.as_mut().unwrap().accepted = true;
        app
    };
    for devices in [
        vec![],
        vec![device(43, Mode::Dfu)],
        vec![device(42, Mode::PortDfu)],
        vec![DeviceInfo { chip_id: 0x8112, ..device(42, Mode::Dfu) }],
        vec![DeviceInfo { board_id: 0x27, ..device(42, Mode::Dfu) }],
        vec![device(42, Mode::Dfu), device(42, Mode::Dfu)],
    ] {
        let mut app = pending();
        app.apply_event(Event::Scan(Ok(devices)));
        assert!(app.confirmation.is_none());
        assert!(app.selected_firmware().is_none());
    }
    let mut app = pending();
    let mut same = device(42, Mode::Dfu);
    same.ap_nonce = vec![1; 32];
    app.apply_event(Event::Scan(Ok(vec![same, device(43, Mode::Dfu)])));
    assert!(app.confirmation.as_ref().unwrap().accepted);
    app.select_device(43);
    assert!(app.confirmation.is_none());
    assert!(app.selected_firmware().is_none());

    let mut app = pending();
    app.set_local_ipsw(true);
    assert!(app.confirmation.is_none());

    let mut app = pending();
    let mut updated = selected_release();
    updated.build = "updated".into();
    app.apply_event(Event::Firmware(1, Ok(updated)));
    assert!(app.confirmation.is_none());
}
