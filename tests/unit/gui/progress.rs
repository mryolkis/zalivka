use super::*;

fn report_weights(app: &mut App, weights: &[(u64, u64)], completed: &[(u64, u64)]) {
    send_worker(
        app,
        progress::Event::OperationWeights {
            weights: weights.to_vec(),
            progresses: completed.to_vec(),
        },
    );
}

#[test]
fn transfer_events_preserve_phase_order_and_stderr_never_changes_progress() {
    let mut app = running_app(Action::Restore);
    let update = progress::Update {
        id: 1,
        stage: "ASR".into(),
        completed: 100,
        total: Some(100),
        bytes_per_second: 10.0,
        elapsed_seconds: 10.0,
        finished: true,
    };
    send_worker(&mut app, progress::Event::Transfer(update.clone()));
    assert!(app.job.as_ref().unwrap().transfers.is_empty());
    report_progress(&mut app, 28, 50);
    assert!(!app.job.as_ref().unwrap().transfers.contains_key(&1));
    assert_eq!(overall(&app), None);
    send_worker(&mut app, progress::Event::RestoreCompleted);
    let line = format!("{:?}", progress::Event::Transfer(update));
    send_worker(&mut app, progress::Event::Log(Record::new(Level::Info, "test", line.clone())));
    assert!(app.job.as_ref().unwrap().transfers.is_empty());
    assert!(!app.job.as_ref().unwrap().can_stop());
    assert_eq!(app.job.as_ref().unwrap().phase(), "Restore complete");
    assert_eq!(app.logs.back().unwrap().message, line);
}

#[test]
fn only_current_transfers_are_listed_regardless_of_device_progress_order() {
    for transfer_first in [false, true] {
        let mut app = running_app(Action::Restore);
        let mut update = transfer(1, "ASR filesystem transfer");
        let mut events = vec![
            progress::Event::Transfer(update.clone()),
            progress::Event::OperationProgress { operation: 13, progress: 9 },
        ];
        if !transfer_first {
            events.reverse();
        }
        for event in events {
            send_worker(&mut app, event);
        }
        assert_eq!(app.job.as_ref().unwrap().transfers.len(), 1);
        let active = &app.job.as_ref().unwrap().transfers[&1];
        assert_eq!(active.update.fraction(), Some(0.6));
        assert_eq!(transfer_stage(&active.update.stage), "ASR filesystem transfer");
        assert_eq!(active.remaining(active.received), Some(4));
        assert!(overall(&app).is_none());
        // The transfer ends independently of the device's current percentage.
        update.finished = true;
        send_worker(&mut app, progress::Event::Transfer(update));
        assert!(app.job.as_ref().unwrap().transfers.is_empty());
    }
}

#[test]
fn identical_names_never_merge_transfers_or_hide_retries() {
    let mut app = running_app(Action::Restore);
    let mut first = transfer(1, "Same name");
    let mut second = first.clone();
    second.id = 2;
    let third = transfer(3, "Same name");
    for update in [&first, &second, &third] {
        send_worker(&mut app, progress::Event::Transfer(update.clone()));
    }
    assert_eq!(app.job.as_ref().unwrap().transfers.len(), 3);
    first.finished = true;
    send_worker(&mut app, progress::Event::Transfer(first.clone()));
    let retry = transfer(4, "Same name");
    send_worker(&mut app, progress::Event::Transfer(retry.clone()));
    send_worker(&mut app, progress::Event::Transfer(first));
    let transfers = &app.job.as_ref().unwrap().transfers;
    assert_eq!(transfers.len(), 3);
    assert_eq!(transfers[&2].update, second);
    assert_eq!(transfers[&4].update, retry);
    send_worker(&mut app, progress::Event::RestoreCompleted);
    assert!(app.job.as_ref().unwrap().transfers.is_empty());
}

#[test]
fn overall_progress_uses_device_weights_and_waits_for_confirmed_completion() {
    let mut app = running_app(Action::Restore);
    assert_eq!(overall(&app), None);
    report_weights(&mut app, &[(12, 1), (13, 8), (55, 1)], &[]);
    assert_eq!(overall(&app), Some(0.0));
    report_progress(&mut app, 13, 25);
    assert_eq!(overall(&app), Some(0.2));
    report_progress(&mut app, 55, 100);
    assert_eq!(overall(&app), Some(0.3));
    assert!(app.job.as_ref().unwrap().transfers.is_empty());
    // New, invalid and restarted subtasks cannot make the total regress.
    for (operation, progress) in [(79, 0), (13, -2), (13, 5), (55, 0)] {
        report_progress(&mut app, operation, progress);
        assert_eq!(overall(&app), Some(0.3));
    }
    send_worker(
        &mut app,
        progress::Event::Checkpoint {
            name: "format_media".into(),
            complete: true,
        },
    );
    assert_eq!(overall(&app), Some(0.3));
    report_progress(&mut app, 12, 100);
    assert_eq!(overall(&app), Some(0.4));
    report_progress(&mut app, 13, 100);
    assert_eq!(overall(&app), Some(0.99));
    // A finished checkpoint or a human-readable line is not final confirmation.
    send_worker(
        &mut app,
        progress::Event::Checkpoint {
            name: "cleanup_send_final_status".into(),
            complete: true,
        },
    );
    send_worker(
        &mut app,
        progress::Event::Log(Record::new(Level::Info, "restore", "Restore complete")),
    );
    assert_eq!(overall(&app), Some(0.99));
    send_worker(&mut app, progress::Event::RestoreCompleted);
    assert_eq!(overall(&app), Some(1.0));
}

#[test]
fn overall_progress_keeps_updates_received_before_their_weights() {
    let mut app = running_app(Action::Restore);
    report_progress(&mut app, 28, 80);
    assert_eq!(overall(&app), None);
    report_weights(&mut app, &[(28, 100), (99, 100)], &[]);
    assert_eq!(overall(&app), Some(0.4));
    report_weights(&mut app, &[(99, 100)], &[]);
    report_weights(&mut app, &[(28, 100)], &[]);
    assert_eq!(overall(&app), Some(0.8));
    send_worker(&mut app, progress::Event::RestoreCompleted);
    assert_eq!(overall(&app), Some(1.0));
}

#[test]
fn overall_progress_uses_completed_weight_units_and_apples_integer_rounding() {
    let mut app = running_app(Action::Restore);
    report_weights(&mut app, &[(13, 1800), (18, 200)], &[(13, 450)]);
    // 450 / 2000 is 22.5%; Apple truncates the overall percentage to 22.
    assert_eq!(overall(&app), Some(0.22));
    for progress in [0, 10, -2, 101] {
        report_progress(&mut app, 13, progress);
        assert_eq!(overall(&app), Some(0.22));
    }
    report_progress(&mut app, 18, -1);
    assert_eq!(overall(&app), Some(0.32));
    assert!(!app.job.as_ref().unwrap().restore_completed);
    report_progress(&mut app, 13, 26);
    assert_eq!(overall(&app), Some(0.33));

    // Each contribution is truncated before the sum, not after it.
    let mut app = running_app(Action::Restore);
    report_weights(&mut app, &[(1, 3), (2, 7)], &[]);
    for operation in [1, 2] {
        report_progress(&mut app, operation, 50);
    }
    assert_eq!(overall(&app), Some(0.4));
}

#[test]
fn overall_progress_replays_real_mac_messages_without_inventing_missing_operations() {
    let traces: std::collections::BTreeMap<String, Vec<serde_json::Value>> =
        serde_json::from_str(include_str!("../../fixtures/restored-progress-26A434.json")).unwrap();
    for (name, action, expected) in [
        ("erase", Action::Restore, 0.99),
        // The device advertises operations 13 and 14 during this Revive, but
        // never reports their progress. They must not be guessed complete.
        ("update", Action::Revive, 0.41),
    ] {
        let mut app = running_app(action);
        for event in &traces[name] {
            let decoded = match event["event"].as_str().unwrap() {
                "operation_weights" => progress::Event::OperationWeights {
                    weights: serde_json::from_value(event["weights"].clone()).unwrap(),
                    progresses: vec![],
                },
                "operation_progress" => progress::Event::OperationProgress {
                    operation: event["operation"].as_u64().unwrap(),
                    progress: event["progress"].as_i64().unwrap(),
                },
                name => panic!("unexpected fixture event {name}"),
            };
            send_worker(&mut app, decoded);
        }
        let job = app.job.as_ref().unwrap();
        assert_eq!(job.overall_fraction, Some(expected), "{name}");
        assert!(!job.restore_completed);
        assert!(!job.can_stop());
        send_worker(&mut app, progress::Event::RestoreCompleted);
        assert_eq!(overall(&app), Some(1.0));
    }
}

#[test]
fn atomic_progress_received_before_weights_is_retained_without_confirming_success() {
    let mut app = running_app(Action::Restore);
    report_progress(&mut app, 12, -1);
    assert_eq!(overall(&app), None);
    report_weights(&mut app, &[(12, 300), (18, 200)], &[]);
    assert_eq!(overall(&app), Some(0.6));
    assert!(!app.job.as_ref().unwrap().restore_completed);
}

#[test]
fn checkpoints_and_operation_completion_preserve_an_active_transfer() {
    let mut app = running_app(Action::Restore);
    report_weights(&mut app, &[(999, 1)], &[]);
    send_worker(&mut app, progress::Event::Transfer(transfer(1, "Current transfer")));
    for complete in [false, true] {
        send_worker(
            &mut app,
            progress::Event::Checkpoint { name: "unlisted_step".into(), complete },
        );
        assert_eq!(app.job.as_ref().unwrap().transfers.len(), 1);
        assert_eq!(overall(&app), Some(0.0));
    }
    report_progress(&mut app, 999, 100);
    assert_eq!(overall(&app), Some(0.99));
    assert_eq!(app.job.as_ref().unwrap().transfers.len(), 1);
}

#[test]
fn stalled_transfer_hides_speed_and_eta() {
    let now = Instant::now();
    let mut t = worker::Transfer {
        update: progress::Update {
            id: 1,
            stage: "BaseSystem".into(),
            completed: 1048576,
            total: Some(3145728),
            bytes_per_second: 1048576.0,
            elapsed_seconds: 1.0,
            finished: false,
        },
        received: now,
    };
    assert_eq!(t.remaining(now), Some(2));
    assert_eq!(t.speed(now + Duration::from_secs(3)), 0.0);
    assert_eq!(t.remaining(now + Duration::from_secs(3)), None);
    t.update.finished = true;
    assert_eq!(t.remaining(now), None);
}

#[test]
fn phase_labels_follow_the_current_language_and_completion_is_terminal() {
    let mut operation = job(Action::Restore);
    operation.progress(progress::Event::Checkpoint {
        name: "writing_filesystem".into(),
        complete: false,
    });
    assert_eq!(operation.phase(), "Stage: writing filesystem");
    let mut localizer = zalivka::localization::Localizer::load();
    localizer.select("ru");
    {
        let _language = localizer.enter();
        assert_eq!(operation.phase(), "Этап: writing filesystem");
        operation.progress(progress::Event::RestoreCompleted);
        operation.progress(progress::Event::Checkpoint {
            name: "late_checkpoint".into(),
            complete: false,
        });
        assert_eq!(operation.phase(), "Восстановление завершено");
    }
    assert_eq!(operation.phase(), "Restore complete");
}
