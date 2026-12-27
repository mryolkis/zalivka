use super::*;

#[test]
fn structured_journal_filters_details_and_saves_each_record_once() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut app = english_app();
    let operation = job(Action::Restore);
    operation.journal.lock().unwrap().log = std::io::BufWriter::new(log.reopen().unwrap());
    app.job = Some(operation);
    for (level, message) in [
        (Level::Trace, "binary dump"),
        (Level::Debug, "protocol details"),
        (Level::Info, "Error: this text is informational"),
        (Level::Warning, "retry"),
        (Level::Error, "connection failed"),
    ] {
        send_worker(&mut app, progress::Event::Log(Record::new(level, "test", message)));
    }
    assert_eq!(app.logs.len(), 5);
    assert_eq!(app.logs[2].level, Level::Info);
    assert!(!app.journal_text(app.log_details).contains("binary dump"));
    assert!(!app.journal_text(app.log_details).contains("protocol details"));
    assert!(app.journal_text(app.log_details).contains("connection failed"));
    app.log_details = true;
    assert!(app.journal_text(app.log_details).contains("binary dump"));
    assert!(app.journal_text(app.log_details).contains("protocol details"));
    send_worker(
        &mut app,
        progress::Event::Transfer(progress::Update {
            id: 1,
            stage: "ASR".into(),
            completed: 0,
            total: Some(100),
            bytes_per_second: 0.0,
            elapsed_seconds: 0.0,
            finished: false,
        }),
    );
    assert_eq!(app.logs.len(), 5);
    let saved = std::fs::read_to_string(log.path()).unwrap();
    assert_eq!(saved.lines().count(), 5);
    assert!(saved.contains("TRACE"));
    assert!(saved.contains("protocol details"));
    assert!(!saved.contains("ZALIVKA_EVENT "));
}

fn finish_with_duplicates(app: &mut App) {
    record_completion(app, true);
    for _ in 0..2 {
        app.tx.send(finished(7, true)).unwrap();
    }
    app.poll();
    assert!(app.job.is_none());
}

fn app_with_read_only_journal(action: Action) -> (App, tempfile::NamedTempFile) {
    let log = tempfile::NamedTempFile::new().unwrap();
    let operation = job(action);
    operation.journal.lock().unwrap().log =
        std::io::BufWriter::new(File::open(log.path()).unwrap());
    let mut app = english_app();
    app.log_path = Some(log.path().into());
    app.job = Some(operation);
    (app, log)
}

#[test]
fn failed_journal_writes_keep_worker_state_and_report_partial_logging() {
    let (mut app, log) = app_with_read_only_journal(Action::Restore);
    send_worker(
        &mut app,
        progress::Event::Log(Record::new(Level::Debug, "test", "original record")),
    );
    assert!(app.log_path.is_none());
    assert_eq!(app.page, Page::Journal);
    assert!(app.notice.as_ref().unwrap().title.contains("incomplete"));
    assert!(app.logs[0].message.contains("original record"));
    assert!(app.logs.iter().any(|record| record.level == Level::Warning
        && record.message.contains("Disk journal incomplete")));
    assert!(!app.job.as_ref().unwrap().can_stop());
    send_worker(&mut app, progress::Event::Log(Record::new(Level::Info, "test", "next record")));
    assert_eq!(app.logs.back().unwrap().message, "next record");
    send_worker(&mut app, progress::Event::RestoreCompleted);
    assert!(!app.job.as_ref().unwrap().can_stop());
    finish_with_duplicates(&mut app);
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.title, Action::Restore.labels().completed);
    assert_eq!(notice.tone, Tone::Neutral);
    assert!(notice.journal_error.is_some());
    assert!(notice.expires_at.is_none());
    assert!(std::fs::read(log.path()).unwrap().is_empty());
}

#[test]
fn a_failure_writing_the_final_record_cannot_report_a_complete_journal() {
    let (mut app, _log) = app_with_read_only_journal(Action::Verify);
    finish_with_duplicates(&mut app);
    assert!(app.log_path.is_none());
    assert_eq!(app.page, Page::Journal);
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.title, Action::Verify.labels().completed);
    assert_eq!(notice.tone, Tone::Neutral);
    assert!(notice.journal_error.is_some());
    assert!(notice.expires_at.is_none());
}

#[test]
fn native_completion_follows_final_events_and_journal_writes() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut app = english_app();
    let operation = job(Action::Restore);
    operation.journal.lock().unwrap().log = std::io::BufWriter::new(log.reopen().unwrap());
    app.job = Some(operation);
    app.poll();
    assert!(app.notice.is_none());
    assert!(app.job.as_ref().unwrap().completion.is_none());
    app.tx.send(finished(999, true)).unwrap();
    send_worker(
        &mut app,
        progress::Event::Log(Record::new(Level::Warning, "test", "final worker message")),
    );
    assert!(app.notice.is_none());
    record_completion(&mut app, true);
    app.poll();
    assert!(app.job.is_none());
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.tone, Tone::Success);
    assert_eq!(notice.title, Action::Restore.labels().completed);
    assert_eq!(notice.detail, progress::MAC_STARTUP_HINT);
    assert!(
        std::fs::read_to_string(log.path())
            .unwrap()
            .contains("final worker message")
    );
}

#[test]
fn completion_carries_reboot_and_journal_errors_without_earlier_gui_updates() {
    for action in [Action::PrepareWindows, Action::ResetDrivers] {
        let mut app = running_app(action);
        app.tx.send(Event::Finished(7, reboot_completion(true))).unwrap();
        // The terminal result cannot be replaced by a conflicting duplicate.
        app.tx.send(finished(7, false)).unwrap();
        assert!(!app.windows_reboot_required);
        app.poll();
        assert!(app.job.is_none());
        assert!(app.windows_reboot_required);
        assert_eq!(app.notice.as_ref().unwrap().title, "Restart Windows");
    }

    let log = tempfile::NamedTempFile::new().unwrap();
    let mut app = running_app(Action::Verify);
    app.log_path = Some(log.path().into());
    app.tx
        .send(Event::Finished(
            7,
            worker::Completion {
                success: true,
                journal_error: Some("journal thread stopped".into()),
                ..Default::default()
            },
        ))
        .unwrap();
    app.poll();
    assert!(app.job.is_none());
    assert!(app.log_path.is_none());
    assert_eq!(app.page, Page::Journal);
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.title, Action::Verify.labels().completed);
    assert_eq!(notice.tone, Tone::Neutral);
    assert_eq!(notice.journal_error.as_deref(), Some("journal thread stopped"));
    assert!(notice.expires_at.is_none());
}

#[test]
fn completion_uses_context_cancellation_without_a_separate_gui_flag() {
    let mut app = running_app(Action::Doctor);
    let state = connect_worker(&mut app);
    let context = app.job.as_ref().unwrap().context.clone();
    std::thread::spawn(move || context.cancel()).join().unwrap();
    let mut completion = std::mem::take(&mut *state.lock().unwrap());
    completion.success = true;
    finish_worker(&mut app, completion);
    app.poll();
    assert!(app.job.is_none());
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.title, "Operation stopped");
    assert_eq!(notice.tone, Tone::Neutral);
    assert_eq!(app.logs.back().unwrap().level, Level::Info);
    assert!(app.logs.back().unwrap().message.starts_with("Operation stopped; elapsed="));
}

#[test]
fn final_record_failure_is_carried_in_the_result_before_the_gui_polls() {
    let (mut app, _log) = app_with_read_only_journal(Action::Verify);
    record_completion(&mut app, true);
    let event = app.rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let Event::Finished(7, completion) = &event else {
        panic!("expected the completed worker result");
    };
    assert!(completion.success, "a journal failure must preserve the operation result");
    assert!(completion.journal_error.is_some());
    assert!(app.notice.is_none());
    assert!(app.log_path.is_some());
    app.tx.send(event).unwrap();
    app.poll();
    assert!(app.job.is_none());
    assert!(app.log_path.is_none());
    let notice = app.notice.as_ref().unwrap();
    assert_eq!(notice.title, Action::Verify.labels().completed);
    assert_eq!(notice.tone, Tone::Neutral);
    assert!(notice.expires_at.is_none());
    assert!(notice.journal_error.is_some());
}
