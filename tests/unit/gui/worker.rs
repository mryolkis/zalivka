use super::*;

#[test]
fn a_state_burst_leaves_time_for_rendering_without_losing_events() {
    let mut app = running_app(Action::Doctor);
    for index in 0..600 {
        app.tx
            .send(Event::Progress(
                7,
                progress::Event::Checkpoint {
                    name: format!("stage_{index}"),
                    complete: false,
                },
            ))
            .unwrap();
    }
    app.poll();
    assert_eq!(app.job.as_ref().unwrap().phase(), "Stage: stage 255");
    app.poll();
    app.poll();
    assert_eq!(app.job.as_ref().unwrap().phase(), "Stage: stage 599");
}

#[test]
fn closing_waits_for_the_job_and_never_cancels_writes_or_setup() {
    for action in [
        Action::Download,
        Action::Verify,
        Action::Doctor,
        Action::Restore,
        Action::Revive,
        Action::InstallUdev,
        Action::ResetDrivers,
        Action::PrepareWindows,
        Action::EnterDfu,
    ] {
        let mut app = running_app(action);
        assert!(!app.request_close());
        assert!(!app.should_close);
        let can_stop = matches!(action, Action::Download | Action::Doctor | Action::Verify);
        let job = app.job.as_ref().unwrap();
        assert_eq!(job.context.cancelled(), can_stop, "{action:?}");
        assert_eq!(job.close_when_done, can_stop);
        job.journal
            .lock()
            .unwrap()
            .record(Record::new(Level::Info, "test", "final entry"));
        app.tx.send(finished(7, !can_stop)).unwrap();
        app.poll();
        assert!(app.job.is_none());
        assert!(app.journal_text(false).contains("final entry"));
        assert_eq!(app.should_close, can_stop);
        assert!(app.request_close());
    }
}

#[test]
fn verification_progress_excludes_the_checksum_and_tracks_bytes_or_entry_count() {
    for (bytes, first, second) in [(Some(400), 0.125, 0.625), (None, 0.25, 0.75)] {
        let mut job = job(Action::Verify);
        let mut checksum = transfer(1, "IPSW verification");
        job.progress(progress::Event::Transfer(checksum.clone()));
        assert_eq!(job.phase(), "Checking archive checksum…");
        checksum.finished = true;
        job.progress(progress::Event::Transfer(checksum));
        assert_eq!(job.overall_fraction, None);
        job.progress(progress::Event::VerificationStarted { entries: 2, bytes });
        for (index, size, expected) in [(1, 100, first), (2, 300, second)] {
            assert_eq!(job.phase(), format!("Checking file {index} of 2"));
            let mut update = transfer(index + 1, "Verifying payload");
            update.completed = size / 2;
            update.total = Some(size);
            job.progress(progress::Event::Transfer(update.clone()));
            assert_eq!(job.overall_fraction, Some(expected));
            update.completed = size;
            update.finished = true;
            job.progress(progress::Event::Transfer(update));
        }
        assert_eq!(job.phase(), "Finishing verification…");
        assert_eq!(job.overall_fraction, Some(0.99));
        assert!(job.transfers.is_empty());
    }
}

#[test]
fn host_restore_stages_replace_stale_checkpoints_without_claiming_success() {
    use progress::Event::{Checkpoint, RestoreStage};
    for action in [Action::Revive, Action::Restore] {
        let mut job = job(action);
        let mut send = |event| {
            job.progress(event);
            assert!(!job.restore_completed);
            assert_ne!(job.overall_fraction, Some(1.0));
            job.phase()
        };
        let phase = "Waiting for restore progress from the Mac";
        assert_eq!(send(RestoreStage(phase)), phase);
        let checkpoint = |name: &str, complete| Checkpoint { name: name.into(), complete };
        assert_eq!(send(checkpoint("install_os", false)), "Stage: install os");
        assert_eq!(send(checkpoint("other_step", true)), "Stage: install os");
        assert_eq!(send(checkpoint("install_os", true)), phase);
        send(checkpoint("install_os", false));
        for stage in [
            "Reconnecting to the Mac",
            "Checking the final restore status",
            "Waiting for the Mac to close the restore session",
        ] {
            assert_eq!(send(RestoreStage(stage)), stage);
        }
    }
}

#[test]
fn job_labels_distinguish_linux_setup_and_revive() {
    let install = job(Action::InstallUdev);
    assert_eq!(install.action.labels().title, "Linux USB setup");
    assert_eq!(install.phase(), "Approve the Linux administrator prompt");
    let mut revive = job(Action::Revive);
    revive.progress(progress::Event::RestoreCompleted);
    assert_eq!(revive.phase(), "Revive complete");
}

#[test]
fn completion_waits_for_pending_logs_without_blocking_the_gui() {
    let mut app = english_app();
    let operation = job(Action::Doctor);
    let journal = operation.journal.clone();
    app.job = Some(operation);
    {
        let mut journal = journal.lock().unwrap();
        journal.record(Record::new(Level::Error, "test", "last operation error"));
    }
    record_completion(&mut app, false);
    let (ready, locked) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _locked = journal.lock().unwrap();
        ready.send(()).unwrap();
        let _ = released.recv_timeout(Duration::from_secs(2));
    });
    locked.recv().unwrap();
    app.poll();
    let still_running = app.job.is_some();
    let completed = app.job.as_mut().unwrap();
    assert!(completed.completion.is_some());
    assert!(completed.stop().is_err());
    assert!(!completed.context.cancelled());
    let _ = release.send(());
    holder.join().unwrap();
    assert!(still_running, "completion must wait until the journal has been drained");
    app.poll();
    assert!(app.job.is_none());
    assert!(app.journal_text(true).contains("last operation error"));
}

#[test]
fn stale_worker_events_do_not_enter_a_new_journal() {
    for active in [false, true] {
        let mut app = english_app();
        if active {
            app.job = Some(job(Action::Restore));
        }
        for event in [
            Event::Progress(
                999,
                progress::Event::Log(Record::new(Level::Error, "test", "stale error")),
            ),
            Event::Progress(999, progress::Event::RestoreCompleted),
            Event::Progress(999, progress::Event::RebootRequired),
            Event::Progress(
                999,
                progress::Event::ProvisioningWarning {
                    message: "stale activation warning".into(),
                },
            ),
            finished(999, true),
        ] {
            app.tx.send(event).unwrap();
        }
        app.poll();
        assert!(app.logs.is_empty());
        assert!(app.notice.is_none());
        assert!(!app.windows_reboot_required);
        if let Some(job) = app.job {
            assert!(job.completion.is_none());
            assert!(!job.restore_completed);
        }
    }
}

#[test]
fn trace_bursts_do_not_evict_the_visible_operation_history() {
    let mut app = english_app();
    push_log(&mut app.logs, Record::new(Level::Info, "restore", "Restore stage"));
    for index in 0..8000 {
        push_log(&mut app.logs, Record::new(Level::Trace, "fdr:conn", index));
    }
    assert_eq!(app.logs.len(), 4000);
    assert!(app.journal_text(false).contains("Restore stage"));
    assert!(app.journal_text(true).contains("7999"));
}

#[test]
fn completion_notice_preserves_cancel_failure_reboot_and_success_priority() {
    use worker::Completion;
    for action in [Action::Restore, Action::Revive] {
        for success in [false, true] {
            let notice = Completion {
                success,
                cancelled: true,
                reboot_required: true,
                warning: Some("activation pending".into()),
                ..Completion::default()
            }
            .into_notice(action);
            assert_eq!(notice.title, "Operation stopped");
            assert!(notice.detail.is_empty());
            assert_eq!(notice.tone, Tone::Neutral);
            assert!(notice.expires_at.is_some());
        }
    }
    for action in [Action::Restore, Action::PrepareWindows, Action::ResetDrivers] {
        let notice = reboot_completion(false).into_notice(action);
        assert_eq!(notice.tone, Tone::Error);
        assert!(notice.title.ends_with(": error"));
        assert!(notice.expires_at.is_none());
    }
    let notice = reboot_completion(true).into_notice(Action::ResetDrivers);
    assert_eq!(notice.title, "Restart Windows");
    assert_eq!(notice.tone, Tone::Neutral);
    assert!(notice.expires_at.is_none());
    for action in [
        Action::Restore,
        Action::Revive,
        Action::Download,
        Action::Verify,
        Action::Doctor,
        Action::PrepareWindows,
        Action::ResetDrivers,
    ] {
        let notice = Completion { success: true, ..Completion::default() }.into_notice(action);
        assert_eq!(notice.title, action.labels().completed);
        assert_eq!(notice.tone, Tone::Success);
        assert!(notice.expires_at.is_some());
        let expected_detail = match action {
            Action::Restore | Action::Revive => progress::MAC_STARTUP_HINT,
            Action::ResetDrivers => "Reconnect the Mac and enter DFU mode.",
            _ => "",
        };
        assert_eq!(notice.detail, expected_detail);
    }
}

#[test]
fn provisioning_warning_survives_completion_and_journal_eviction() {
    for action in [Action::Restore, Action::Revive] {
        let mut app = running_app(action);
        let state = connect_worker(&mut app);
        let message = "Could not obtain Apple certificates. Connect the Mac to Wi-Fi or Ethernet and complete activation.";
        app.job.as_ref().unwrap().context.run(|| {
            progress::Event::ProvisioningWarning { message: message.into() }.emit();
        });
        send_worker(&mut app, progress::Event::RestoreCompleted);
        for index in 0..4001 {
            push_log(&mut app.logs, Record::new(Level::Info, "test", format!("message {index}")));
        }
        let mut completion = std::mem::take(&mut *state.lock().unwrap());
        completion.success = true;
        assert_eq!(overall(&app), Some(1.0));
        let failed = worker::Completion {
            warning: completion.warning.clone(),
            ..Default::default()
        };
        assert_eq!(failed.into_notice(action).tone, Tone::Error);
        finish_worker(&mut app, completion);
        // A duplicate incomplete result cannot erase the worker's warning.
        app.tx.send(finished(7, true)).unwrap();
        app.poll();
        assert!(app.job.is_none());
        let notice = app.notice.as_ref().unwrap();
        assert_eq!(notice.tone, Tone::Neutral);
        assert!(notice.title.contains("check activation"));
        assert_eq!(notice.detail, message);
        assert!(notice.expires_at.is_none());
        assert_eq!(app.logs.back().unwrap().level, Level::Warning);
    }
}

#[test]
fn completion_records_label_duration_without_adding_it_to_notifications() {
    for (action, expected_detail, expected_record) in [
        (
            Action::ResetDrivers,
            "Reconnect the Mac and enter DFU mode.",
            "USB driver reset complete; elapsed=00:00:01",
        ),
        (Action::Verify, "", "IPSW verified; elapsed=00:00:01"),
    ] {
        let log = tempfile::NamedTempFile::new().unwrap();
        let mut operation = job(action);
        operation.journal.lock().unwrap().log = std::io::BufWriter::new(log.reopen().unwrap());
        operation.started = Instant::now() - Duration::from_secs(1);
        let mut app = english_app();
        app.job = Some(operation);
        record_completion(&mut app, true);
        for _ in 0..2 {
            app.tx.send(finished(7, true)).unwrap();
        }
        app.poll();
        assert!(app.job.is_none());
        assert_eq!(app.notice.as_ref().unwrap().detail, expected_detail);
        assert_eq!(app.logs.back().unwrap().message, expected_record);
        let saved = std::fs::read_to_string(log.path()).unwrap();
        assert!(saved.contains(expected_record));
        assert_eq!(saved.lines().count(), 1);
    }
}

#[test]
fn worker_state_survives_journal_eviction_and_protects_restore_from_stopping() {
    let mut app = running_app(Action::Restore);
    assert!(!app.job.as_ref().unwrap().can_stop());
    push_log(&mut app.logs, Record::new(Level::Info, "test", "Restore complete"));
    push_log(
        &mut app.logs,
        Record::new(Level::Warning, "test", "Restart Windows before restoring the Mac."),
    );
    app.tx
        .send(Event::Progress(
            7,
            progress::Event::Log(Record::new(
                Level::Info,
                "test",
                format!("{:?}", progress::Event::RestoreCompleted),
            )),
        ))
        .unwrap();
    app.poll();
    assert!(!app.job.as_ref().unwrap().can_stop());
    assert!(!app.windows_reboot_required);

    report_progress(&mut app, 28, 50);
    assert_eq!(overall(&app), None);
    report_progress(&mut app, 28, -1);
    assert_eq!(overall(&app), None);
    send_worker(
        &mut app,
        progress::Event::Checkpoint {
            name: "update_firmware".into(),
            complete: false,
        },
    );
    assert_eq!(app.job.as_ref().unwrap().phase(), "Stage: update firmware");
    send_worker(&mut app, progress::Event::RestoreCompleted);
    for index in 0..4001 {
        push_log(&mut app.logs, Record::new(Level::Info, "test", format!("message {index}")));
    }
    assert_eq!(app.logs.len(), 4000);
    let job = app.job.as_mut().unwrap();
    assert_eq!(
        worker::Completion { success: true, ..Default::default() }
            .into_notice(job.action)
            .detail,
        progress::MAC_STARTUP_HINT
    );
    assert!(!job.can_stop());
    assert!(job.stop().is_err());
    job.action = Action::PrepareWindows;
    assert!(!job.can_stop());
    job.action = Action::ResetDrivers;
    assert!(!job.can_stop());
    assert_eq!(reboot_completion(true).into_notice(job.action).title, "Restart Windows");
    send_worker(&mut app, progress::Event::RebootRequired);
    assert!(app.windows_reboot_required);
}

#[test]
fn driver_reset_waits_for_completion_and_prompts_to_reconnect_or_reboot() {
    let job = job(Action::ResetDrivers);
    assert!(!job.can_stop());
    let notice = worker::Completion { success: true, ..Default::default() }.into_notice(job.action);
    assert_eq!(notice.title, Action::ResetDrivers.labels().completed);
    assert!(notice.detail.contains("enter DFU mode"));
    assert_eq!(reboot_completion(true).into_notice(job.action).title, "Restart Windows");
    assert_eq!(reboot_completion(false).into_notice(job.action).tone, Tone::Error);
}
