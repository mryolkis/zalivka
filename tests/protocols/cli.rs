use super::*;

#[test]
fn cli_inspection_and_offline_plan_run_without_usb() {
    let file = fixture(None, false);
    let inspect = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("inspect")
        .arg(file.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(inspect.status.success(), "{}", String::from_utf8_lossy(&inspect.stderr));
    let output: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(output["identities"][0]["device_class"], "j313ap");
    assert_eq!(output["products"][0], "MacBookAir10,1");
    let manifest = Ipsw::open(file.path()).unwrap().read("BuildManifest.plist").unwrap();
    let expected = base16ct::lower::encode_string(&sha2::Sha256::digest(manifest));
    assert_eq!(output["build_manifest_sha256"], expected);
    let plan = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("plan")
        .arg(file.path())
        .args(["--identity", "0"])
        .output()
        .unwrap();
    assert!(plan.status.success(), "{}", String::from_utf8_lossy(&plan.stderr));
    let output: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(output["hardware_checked"], false);
    assert_eq!(output["port_controller_checked"], false);
    assert_eq!(output["firmware"]["build_manifest_sha256"], expected);
    assert!(output["device_mode"].is_null());
    assert!(output["filesystem_checks"].is_null());
    assert_eq!(output["boot_components_verified"], true);
    assert_eq!(output["runtime_operations_known"], false);
    assert_eq!(output["hardware_restore_validated"], false);
    assert!(!output["limitations"].to_string().contains("no physical Mac restore"));
    assert!(output.get("stages").is_none());
}

#[test]
fn offline_plan_checks_shared_or_distinct_filesystems_without_preparing_asr_copies() {
    let check = |file: &tempfile::NamedTempFile| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
            .arg("plan")
            .arg(file.path())
            .args(["--identity", "0", "--check-filesystems"])
            .output()
            .unwrap()
    };
    let missing = check(&fixture(None, false));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("declared recoveryOS variant"));

    let mut recovery = recovery_identity();
    let shared =
        fixture_compression(Some(recovery.clone()), false, &[], zip::CompressionMethod::Deflated);
    let output = check(&shared);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let files = plan["filesystem_checks"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["path"], "Firmware/OS");
    assert_eq!(files[0]["crc_only"], false);
    assert_eq!(files[0]["manifest_digests"], 1);
    let mut ipsw = Ipsw::open(shared.path()).unwrap();
    ipsw.check_filesystems(&identity()).unwrap();
    assert!(ipsw.image("Firmware/OS").is_err());

    let image = b"separate recovery filesystem";
    manifest_mut(&mut recovery).insert("OS".into(), component_entry("Recovery.dmg", image));
    let separate = fixture_files(Some(recovery.clone()), false, &[("Recovery.dmg", image)]);
    let output = check(&separate);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let files = plan["filesystem_checks"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|entry| entry["path"] == "Recovery.dmg"));
    let corrupt = fixture_files(Some(recovery), false, &[("Recovery.dmg", b"unrelated data")]);
    let output = check(&corrupt);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("digest mismatch"));
}

#[test]
fn plan_checks_encrypted_recovery_filesystems_offline_with_an_explicit_key() {
    use base64::Engine;
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/aea-verification.json")).unwrap();
    let decode = |value: &serde_json::Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().unwrap())
            .unwrap()
    };
    let key = vectors["key"].as_str().unwrap();
    let encrypted = decode(&vectors["vectors"][1]["archive"]);
    let fixture = |plaintext: &[u8]| {
        let mut recovery = recovery_identity();
        manifest_mut(&mut recovery).insert("OS".into(), component_entry("Recovery.aea", plaintext));
        fixture_compression(
            Some(recovery),
            false,
            &[("Recovery.aea", &encrypted)],
            zip::CompressionMethod::Deflated,
        )
    };
    let plan = |file: &tempfile::NamedTempFile, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
            .arg("plan")
            .arg(file.path())
            .args(["--identity", "0", "--check-filesystems"])
            .args(args)
            .output()
            .unwrap()
    };
    let file = fixture(&decode(&vectors["plaintext"]));
    for (args, verified) in [(&[][..], false), (&["--aea-key", key][..], true)] {
        let output = plan(&file, args);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(key));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(!report.to_string().contains(key));
        let files = report["filesystem_checks"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        let recovery = files.iter().find(|f| f["path"] == "Recovery.aea").unwrap();
        assert_eq!(recovery["crc_only"], !verified);
        assert_eq!(recovery["aea"]["content_verified"], verified);
        assert_eq!(recovery["manifest_digests"], usize::from(verified));
        assert_eq!(recovery["skipped_checks"].as_array().unwrap().is_empty(), verified);
    }
    let wrong = "ff".repeat(32);
    for (file, key, reason) in [
        (&file, wrong.as_str(), "authentication failed"),
        (&fixture(b"different plaintext"), key, "digest mismatch"),
    ] {
        let output = plan(file, &["--aea-key", key]);
        assert!(!output.status.success() && output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason) && !error.contains(key), "{error}");
    }
}

#[test]
fn executable_version_identifies_the_exact_build() {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        format!("zalivka {}", zalivka::VERSION)
    );
    let package_version = env!("CARGO_PKG_VERSION");
    if let Some(version) = option_env!("ZALIVKA_RELEASE_VERSION") {
        assert_eq!(zalivka::VERSION, version);
        assert_eq!(version, package_version);
        return;
    }
    let separator = if package_version.contains('+') {
        '.'
    } else {
        '+'
    };
    assert!(zalivka::VERSION.starts_with(&format!("{package_version}{separator}")));
    let mut parts = zalivka::VERSION.rsplit('.');
    let built_at = parts.next().unwrap().parse::<u128>().unwrap();
    assert!(built_at > 0);
    assert!(!parts.next().unwrap().is_empty());
}

#[test]
fn offline_plan_uses_the_manifest_component_names_and_stage_flags() {
    let bytes = im4p(b"nx26");
    let mut id = identity();
    for (name, first) in [("FutureFirst", true), ("FutureSecond", false)] {
        let mut entry = component_entry("Firmware/future", &bytes);
        let info = info_mut(&mut entry);
        info.remove("Img4PayloadType");
        info.insert("IsLoadedByiBoot".into(), true.into());
        info.insert("IsLoadedByiBootStage1".into(), first.into());
        manifest_mut(&mut id).insert(name.into(), entry);
    }
    let file = fixture_files(Some(id), false, &[("Firmware/future", &bytes)]);
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("plan")
        .arg(file.path())
        .args(["--identity", "1"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let plan: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    for (stage, expected) in [(0, "FutureFirst"), (1, "FutureSecond")] {
        let components = plan["iboot_firmware_stages"][stage]
            .as_array()
            .unwrap()
            .iter()
            .filter(|step| step["kind"] == "component")
            .map(|step| step["value"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(components, [expected]);
    }
    assert_eq!(plan["runtime_operations_known"], false);
    assert!(plan.get("stages").is_none());
}

#[test]
fn cli_defaults_to_trace_and_keeps_stdout_machine_readable() {
    let file = fixture(None, false);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("verify")
        .arg(file.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["entries"].as_u64().unwrap() > 0);
    let diagnostics = String::from_utf8(output.stderr).unwrap();
    assert!(diagnostics.contains("TRACE"));
    assert!(diagnostics.contains("DEBUG"));
    assert!(diagnostics.contains("ipsw:zip"));
    assert!(!diagnostics.contains("ZALIVKA_EVENT "));
}

#[test]
fn native_verification_emits_typed_progress_and_complete_diagnostics() {
    let file = fixture(None, false);
    let events = Arc::new(Mutex::new(Vec::new()));
    let output = events.clone();
    let report = zalivka::progress::Context::new(move |event| output.lock().unwrap().push(event))
        .run(|| zalivka::operations::verify_with_options(file.path(), None, &Default::default()))
        .unwrap();
    let events = events.lock().unwrap();
    assert!(events.iter().any(|event| matches!(event,
        zalivka::progress::Event::VerificationStarted { entries, bytes: Some(bytes) }
        if *entries == report.entries && *bytes == report.uncompressed_bytes
    )));
    let mut started = std::collections::HashSet::new();
    let mut completed = std::collections::HashSet::new();
    let mut bytes = 0;
    for event in events.iter() {
        if let zalivka::progress::Event::Transfer(update) = event {
            assert!(update.stage.starts_with("Verifying "));
            if update.finished {
                assert!(completed.insert(update.id));
                assert_eq!(update.total, Some(update.completed));
                bytes += update.completed;
            } else {
                started.insert(update.id);
            }
        }
    }
    assert!(!started.is_empty());
    assert_eq!(started, completed);
    assert_eq!(started.len(), report.entries);
    assert_eq!(bytes, report.uncompressed_bytes);
    assert!(events.iter().any(|event| matches!(event,
        zalivka::progress::Event::Log(record) if record.level == zalivka::logging::Level::Trace)));
}

#[test]
fn cli_restore_requires_erase_before_accessing_usb() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .args(["restore", "absent.ipsw", "--ecid", "1234"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("--erase"));
    assert!(!error.contains("--experimental"));
}

#[cfg(windows)]
#[test]
fn private_uac_entry_rejects_invalid_actions_and_log_pipe_identifiers() {
    for args in [
        vec!["--driver-helper", "unknown", "invalid"],
        vec!["--driver-helper", "prepare", "../file"],
        vec!["--driver-helper", "reset", "C:/Windows/System32/file"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("drivers:uac"));
    }
}
