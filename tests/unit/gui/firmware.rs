use super::*;

fn verification_archive(payload: &[u8]) -> tempfile::NamedTempFile {
    use std::io::Write;
    let file = tempfile::Builder::new().suffix(".ipsw").tempfile().unwrap();
    let mut zip = zip::ZipWriter::new(file.reopen().unwrap());
    zip.start_file("BuildManifest.plist", zip::write::SimpleFileOptions::default())
        .unwrap();
    let manifest = zalivka::wire::dict([
        ("SupportedProductTypes", plist::Value::Array(vec!["MacBookPro17,1".into()])),
        ("ProductVersion", "11.0".into()),
        ("ProductBuildVersion", "20A2411".into()),
        (
            "BuildIdentities",
            plist::Value::Array(vec![zalivka::wire::dict([
                ("ApChipID", 0x8103u64.into()),
                ("ApBoardID", 0x0au64.into()),
                (
                    "Info",
                    zalivka::wire::dict([
                        ("Variant", "Customer Update Install (IPSW)".into()),
                        ("RestoreBehavior", "Update".into()),
                        ("DeviceClass", "j313ap".into()),
                    ]),
                ),
                ("Manifest", zalivka::wire::dict([] as [(&str, plist::Value); 0])),
            ])]),
        ),
    ]);
    manifest.to_writer_xml(&mut zip).unwrap();
    zip.start_file("payload", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(payload).unwrap();
    zip.finish().unwrap();
    file
}

#[test]
fn plan_picker_is_offline_cancellable_and_bound_to_the_inspected_manifest() {
    use crate::cli::PlanTarget;
    let file = verification_archive(b"local");
    let dir = tempfile::tempdir().unwrap();
    let transcript = dir.path().join("plan.jsonl");
    let mut setup = Setup::default();
    setup.set_path(Picker::Firmware, file.path());
    setup.verification.online = true;
    setup.verification.checksum = "unused by plan".to_string();
    let Some(Outcome::Inspected(mut selection)) = setup.run(Action::Inspect, &transcript).unwrap()
    else {
        panic!()
    };
    assert_eq!(selection.target, Some(PlanTarget::Identity(0)));
    assert_eq!(selection.behavior, zalivka::ipsw::Behavior::Update);
    assert!(!selection.filesystems);
    assert!(job(Action::Plan).can_stop() && job(Action::Inspect).can_stop());
    assert!(!Action::Plan.writes_device());
    selection.firmware.build_manifest_sha256.clear();
    setup.plan = Some(selection);
    setup.validate(Action::Plan).unwrap();
    let err = setup.run(Action::Plan, &transcript).err().unwrap();
    assert!(err.to_string().contains("BuildManifest changed"));
    assert!(!transcript.with_extension("json").exists());
    assert!(setup.restore_options(&transcript).is_err());
    setup.set_path(Picker::Firmware, Path::new("other.ipsw"));
    assert!(setup.plan.is_none());
}

#[test]
fn plan_choices_exclude_only_referenced_companions_and_keep_manifest_indices() {
    use crate::cli::PlanTarget;
    use zalivka::ipsw::{Behavior, IdentitySummary};
    let file = verification_archive(b"local");
    let mut setup = Setup::default();
    setup.set_path(Picker::Firmware, file.path());
    let Some(Outcome::Inspected(mut plan)) =
        setup.run(Action::Inspect, Path::new("unused.jsonl")).unwrap()
    else {
        panic!()
    };
    let companion = IdentitySummary {
        variant: "macOS Customer".into(),
        restore_behavior: "Erase".into(),
        ..plan.identities[0].clone()
    };
    let primary = IdentitySummary {
        index: 1,
        variant: "Customer Erase Install (IPSW)".into(),
        macos_variant: Some(companion.variant.clone()),
        ..companion.clone()
    };
    let other = IdentitySummary {
        index: 2,
        board_id: companion.board_id + 1,
        restore_behavior: "Update".into(),
        ..companion.clone()
    };
    let mut identities = vec![companion, primary, other];
    IdentitySummary::retain_restore_targets(&mut identities);
    plan.identities = identities;
    for (behavior, index) in [(Behavior::Erase, 1), (Behavior::Update, 2)] {
        plan.behavior = behavior;
        plan.select_unique();
        assert_eq!(plan.target, Some(PlanTarget::Identity(index)));
        assert_eq!(plan.selected_identity().unwrap().index, index);
        assert_eq!(plan.blocked_reason(None), None);
    }
    plan.target = Some(PlanTarget::Identity(1));
    assert_eq!(plan.blocked_reason(None), Some("Select a build identity"));
    plan.target = None;
    assert_eq!(plan.blocked_reason(None), Some("Select a build identity"));
}

#[test]
fn plan_target_is_pinned_and_disconnection_blocks_start() {
    use crate::cli::PlanTarget;
    let file = verification_archive(b"local");
    let mut app = running_app(Action::Inspect);
    app.setup.ecid = Some(42);
    app.devices.push(device(42, Mode::Dfu));
    app.setup.set_path(Picker::Firmware, file.path());
    let outcome = app.setup.run(Action::Inspect, Path::new("unused.jsonl")).unwrap();
    finish_worker(
        &mut app,
        worker::Completion {
            success: true,
            outcome,
            ..Default::default()
        },
    );
    app.poll();
    let target = Some(PlanTarget::Device(42));
    assert_eq!(app.setup.plan.as_ref().unwrap().target, target);
    app.apply_event(Event::Scan(Ok(vec![device(43, Mode::Dfu)])));
    app.start(Action::Plan);
    assert_eq!(app.setup.plan.as_ref().unwrap().target, target);
    assert!(app.job.is_none());
    assert_eq!(app.notice.unwrap().detail, "The selected Mac is unavailable in DFU mode");
}

fn archive_checksum(path: &Path) -> String {
    use sha2::Digest;
    base16ct::lower::encode_string(&sha2::Sha256::digest(std::fs::read(path).unwrap()))
}

#[test]
fn download_reports_the_active_stage_and_only_offers_successful_files() {
    let mut job = job(Action::Download);
    for (stage, label) in [
        ("IPSW download", "IPSW download"),
        ("IPSW verification", "Checking archive checksum…"),
    ] {
        job.progress(progress::Event::Transfer(transfer(1, stage)));
        assert_eq!(job.phase(), label);
    }
    for (success, cancelled) in [(false, false), (true, true)] {
        let notice = worker::Completion {
            success,
            cancelled,
            outcome: Some(Outcome::Downloaded { path: "cached.ipsw".into(), sha1: None }),
            ..Default::default()
        }
        .into_notice(Action::Download);
        assert!(notice.outcome.is_none());
    }
}

#[test]
fn download_button_selects_the_verified_file_and_resets_previous_keys() {
    use sha1::Digest;
    let file = verification_archive(b"small payload");
    let sha1 = sha1::Sha1::digest(std::fs::read(file.path()).unwrap()).into();
    let mut app = english_app();
    app.scanning = true;
    app.setup.ipsw = file.path().display().to_string();
    app.setup.verification = setup::VerificationOptions {
        checksum: "00".repeat(32),
        private_key: "old.pem".into(),
        aea_key: "01".repeat(32),
        online: true,
    };
    let notice = worker::Completion {
        success: true,
        outcome: Some(Outcome::Downloaded {
            path: file.path().into(),
            sha1: Some(sha1),
        }),
        ..Default::default()
    }
    .into_notice(Action::Download);
    assert!(notice.expires_at.is_none());
    app.notice = Some(notice);
    assert!(!app.setup.use_local_ipsw);
    app.select_download();
    assert!(app.notice.is_none());
    assert!(app.setup.use_local_ipsw);
    assert!(app.job.is_none());
    assert_eq!(app.setup.local_file().unwrap(), file.path());
    assert_eq!(app.setup.verification.checksum, base16ct::lower::encode_string(&sha1));
    assert!(app.setup.verification.private_key.is_empty());
    assert!(app.setup.verification.aea_key.is_empty());
    assert!(!app.setup.verification.online);
    let dir = tempfile::tempdir().unwrap();
    let outcome = app.setup.run(Action::Verify, &dir.path().join("verify.jsonl")).unwrap();
    assert!(matches!(outcome, Some(Outcome::Verified(summary)) if summary.checksum_verified));
}

#[test]
fn gui_verifies_an_ipsw_directly_and_keeps_trace_hidden_by_default() {
    use base64::Engine;
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/aea-verification.json")).unwrap();
    let encrypted = base64::engine::general_purpose::STANDARD
        .decode(vectors["vectors"][0]["archive"].as_str().unwrap())
        .unwrap();
    let file = verification_archive(&encrypted);
    let mut app = english_app();
    app.setup.set_path(Picker::Firmware, file.path());
    app.setup.verification.checksum = format!(" {} ", archive_checksum(file.path()));
    let key = vectors["key"].as_str().unwrap();
    app.setup.verification.aea_key = key.into();
    app.start(Action::Verify);
    assert!(app.setup.verification.aea_key.is_empty());
    assert!(
        app.job.is_some(),
        "verification did not start: {:?}",
        app.notice.as_ref().map(|notice| (&notice.title, &notice.detail))
    );
    let path = app.log_path.clone().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.job.is_some() && Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.job.is_none());
    assert_eq!(app.notice.as_ref().unwrap().tone, Tone::Success);
    assert_eq!(app.logs.front().unwrap().source, "session");
    assert!(!app.log_details);
    assert!(!app.journal_text(false).contains("ipsw:zip"));
    assert!(app.journal_text(true).contains("ipsw:zip"));
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("TRACE"));
    assert!(saved.contains("IPSW verified"));
    assert!(!saved.contains("ZALIVKA_EVENT "));
    assert!(!saved.contains(key));
    let report_path = path.with_extension("json");
    let report = std::fs::read_to_string(&report_path).unwrap();
    assert!(!report.contains(key));
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["archive_checksum_verified"], true);
    assert_eq!(report["archive_checksum"], archive_checksum(file.path()));
    assert_eq!(report["firmware"]["version"], "11.0");
    assert_eq!(report["firmware"]["build"], "20A2411");
    assert_eq!(report["files"][1]["aea"]["content_verified"], true);
    let Some(Outcome::Verified(summary)) = &app.notice.as_ref().unwrap().outcome else {
        panic!()
    };
    assert_eq!(summary.version_build, Some(("11.0".into(), "20A2411".into())));
    assert_eq!(summary.report_name.as_deref(), report_path.file_name().unwrap().to_str());
    std::fs::remove_file(report_path).unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn gui_reports_skipped_aea_content_even_with_a_trusted_archive_checksum() {
    use base64::Engine;
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/aea-verification.json")).unwrap();
    let encrypted = base64::engine::general_purpose::STANDARD
        .decode(vectors["vectors"][0]["archive"].as_str().unwrap())
        .unwrap();
    let file = verification_archive(&encrypted);
    let mut setup = Setup::default();
    setup.set_path(Picker::Firmware, file.path());
    setup.verification.checksum = archive_checksum(file.path());
    assert!(!setup.verification.online);
    let directory = tempfile::tempdir().unwrap();
    let transcript = directory.path().join("verify.jsonl");
    let outcome = setup.run(Action::Verify, &transcript).unwrap();
    let completion = worker::Completion {
        success: true,
        outcome,
        ..Default::default()
    };
    let notice = completion.into_notice(Action::Verify);
    assert_eq!(notice.title, "IPSW verification incomplete");
    assert_eq!(notice.tone, Tone::Neutral);
    assert!(notice.expires_at.is_none());
    let Some(Outcome::Verified(summary)) = notice.outcome else {
        panic!()
    };
    assert_eq!(summary.unchecked_aea, 1);
    assert!(summary.checksum_verified);
    assert_eq!(summary.report_name.as_deref(), Some("verify.json"));
}

#[test]
fn cancelling_after_the_last_zip_block_does_not_publish_a_verification_report() {
    let file = verification_archive(b"last block");
    let directory = tempfile::tempdir().unwrap();
    let transcript = directory.path().join("verify.log");
    let mut setup = Setup::default();
    setup.set_path(Picker::Firmware, file.path());
    let context = std::sync::Arc::new_cyclic(|weak: &std::sync::Weak<progress::Context>| {
        let context = weak.clone();
        progress::Context::new(move |event| {
            if let progress::Event::Transfer(update) = event
                && update.stage == "Verifying payload"
                && update.finished
            {
                context.upgrade().unwrap().cancel();
            }
        })
    });
    let result = context.run(|| setup.run(Action::Verify, &transcript));
    assert!(context.cancelled());
    assert!(!transcript.with_extension("json").exists());
    assert!(result.is_err());
}

#[test]
fn gui_verification_does_not_replace_reports_or_reuse_credentials_for_another_ipsw() {
    let file = verification_archive(b"small payload");
    let directory = tempfile::tempdir().unwrap();
    let transcript = directory.path().join("verify.jsonl");
    let report = transcript.with_extension("json");
    let mut setup = Setup::default();
    setup.set_path(Picker::Firmware, file.path());
    setup.verification.checksum = "00".repeat(32);
    assert!(setup.run(Action::Verify, &transcript).is_err());
    assert!(!report.exists());
    setup.verification.checksum = archive_checksum(file.path());
    std::fs::write(&report, "prior report").unwrap();
    let outcome = setup.run(Action::Verify, &transcript).unwrap();
    let completion = worker::Completion {
        success: true,
        outcome,
        ..Default::default()
    };
    let notice = completion.into_notice(Action::Verify);
    assert_eq!(notice.title, "IPSW verified");
    assert_eq!(notice.tone, Tone::Neutral);
    let Some(Outcome::Verified(summary)) = notice.outcome else {
        panic!()
    };
    assert!(summary.report_name.is_none());
    assert_eq!(std::fs::read_to_string(report).unwrap(), "prior report");
    setup.verification.aea_key = "01".repeat(32);
    setup.verification.online = true;
    setup.set_path(Picker::AeaPrivateKey, Path::new("key.pem"));
    assert!(setup.run(Action::Verify, &transcript).is_err());
    setup.set_path(Picker::Firmware, Path::new("other.ipsw"));
    assert!(setup.verification.checksum.is_empty());
    assert!(setup.verification.aea_key.is_empty());
    assert!(setup.verification.private_key.is_empty());
    assert!(!setup.verification.online);
}

#[test]
fn automatic_firmware_shows_selection_and_clears_it_after_disconnect() {
    let mut app = english_app();
    assert!(!app.refresh_firmware(false));
    assert!(app.firmware.is_none());
    assert_eq!(app.firmware_request, 0);

    app.setup.ecid = Some(42);
    app.devices.push(device(42, Mode::Dfu));
    app.firmware_request = 1;
    app.firmware = Some(FirmwareSelection {
        device: device_key(&app.devices[0]),
        release: None,
    });
    assert_eq!(app.firmware_blocked(), Some("Finding firmware…"));
    assert!(!app.refresh_firmware(false));
    app.tx.send(Event::Firmware(1, Ok(selected_release()))).unwrap();
    app.poll();
    assert_eq!(app.selected_firmware().unwrap().as_ref().unwrap(), &selected_release());
    // USB scanning can refresh nonces without changing the firmware model.
    app.devices[0].ap_nonce = vec![1; 32];
    app.tx.send(Event::Scan(Ok(app.devices.clone()))).unwrap();
    app.poll();
    assert_eq!(app.firmware_blocked(), None);
    assert_eq!(app.firmware_request, 1);

    app.tx.send(Event::Scan(Ok(vec![]))).unwrap();
    app.poll();
    assert!(app.firmware.is_none());
    assert!(app.selected_firmware().is_none());
    app.tx.send(Event::Firmware(1, Ok(selected_release()))).unwrap();
    app.poll();
    assert!(app.firmware.is_none());
}

#[test]
fn firmware_lookup_ignores_superseded_requests_and_surfaces_network_failure() {
    let mut app = english_app();
    app.setup.ecid = Some(42);
    app.devices.push(device(42, Mode::Dfu));
    app.firmware_request = 2;
    app.firmware = Some(FirmwareSelection {
        device: device_key(&app.devices[0]),
        release: None,
    });
    app.tx.send(Event::Firmware(1, Ok(selected_release()))).unwrap();
    app.poll();
    assert!(app.firmware.as_ref().unwrap().release.is_none());
    app.start(Action::Download);
    assert!(app.job.is_none());
    assert_eq!(app.notice.as_ref().unwrap().detail, "Finding firmware…");
    app.tx.send(Event::Firmware(2, Err("offline".into()))).unwrap();
    app.poll();
    assert_eq!(app.firmware_blocked(), Some("Could not find compatible firmware"));
    assert_eq!(app.selected_firmware().unwrap().as_ref().unwrap_err(), "offline");
    app.start(Action::Download);
    assert!(app.job.is_none());
    assert_eq!(app.notice.as_ref().unwrap().detail, "Could not find compatible firmware");
    assert_eq!(app.firmware_request, 2);

    // A result for the previous hardware must not be applied after a mode change,
    // even if no new lookup has started yet (for example, while using local IPSW).
    app.devices[0].mode = Mode::Recovery;
    app.tx.send(Event::Firmware(2, Ok(selected_release()))).unwrap();
    app.poll();
    assert!(app.firmware.is_none());
}
