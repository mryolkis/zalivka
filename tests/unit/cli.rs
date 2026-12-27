use super::*;

#[test]
fn plan_requires_one_matching_device_in_a_restore_mode() {
    let device = |mode| DeviceInfo::parse("CPID:8103 BDID:0a ECID:2a", mode).unwrap();
    for mode in [Mode::Dfu, Mode::PortDfu] {
        assert_eq!(plan_target(vec![device(mode)], 42).unwrap().mode, mode);
    }
    assert!(plan_target(vec![device(Mode::Recovery)], 42).is_err());
    assert!(plan_target(vec![device(Mode::Dfu)], 43).is_err());
    assert!(plan_target(vec![device(Mode::Dfu), device(Mode::PortDfu)], 42).is_err());
}

#[test]
fn restore_logs_needs_only_an_ecid_and_new_output_directory() {
    match Command::try_parse_from([
        "zalivka",
        "restore-logs",
        "--ecid",
        "000370603a8a4026",
        "--output",
        "evidence",
    ])
    .unwrap()
    {
        Command::RestoreLogs { ecid, output } => {
            assert_eq!(ecid, 0x000370603a8a4026);
            assert_eq!(output, PathBuf::from("evidence"));
        }
        _ => panic!("wrong command"),
    }
    assert!(Command::try_parse_from(["zalivka", "restore-logs", "--ecid", "1234"]).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn native_dfu_helper_accepts_a_literal_prompt_and_stays_hidden() {
    let prompt = "Zalivka: Вход в DFU $HOME $(id);";
    match Command::try_parse_from(["zalivka", "enter-dfu-helper", "--prompt", prompt]).unwrap() {
        Command::EnterDfuHelper { prompt: value } => assert_eq!(value.as_deref(), Some(prompt)),
        _ => panic!("wrong command"),
    }
    assert!(Command::try_parse_from(["zalivka", "enter-dfu-helper"]).is_ok());
    use clap::CommandFactory;
    let help = Command::command().render_help().to_string();
    assert!(help.contains("enter-dfu"));
    assert!(!help.contains("enter-dfu-helper"));
}

#[test]
fn driver_reset_is_a_separate_command_without_a_device_or_firmware() {
    assert!(matches!(
        Command::try_parse_from(["zalivka", "drivers", "reset"]).unwrap(),
        Command::Drivers(DriverCommand::Reset)
    ));
    assert!(Command::try_parse_from(["zalivka", "drivers", "reset-elevated"]).is_err());
    assert!(Command::try_parse_from(["zalivka", "drivers", "prepare-elevated"]).is_err());
}

#[test]
fn cli_has_no_logging_switches_or_gui_service_parameters() {
    for flag in ["--trace", "--verbose", "-v", "--elevated-log", "--driver-helper"] {
        assert!(Command::try_parse_from(["zalivka", flag, "doctor"]).is_err());
    }
    assert!(
        Command::try_parse_from(["zalivka", "revive", "--ecid", "2a", "--experimental"]).is_err()
    );
}

#[test]
fn boot_state_requires_an_explicit_flag_to_load_ibss() {
    for load in [false, true] {
        let mut args = vec!["zalivka", "boot-state", "firmware.ipsw", "--ecid", "1234"];
        if load {
            args.push("--load-ibss");
        }
        match Command::try_parse_from(args).unwrap() {
            Command::BootState { ecid, load_ibss, .. } => {
                assert_eq!(ecid, 0x1234);
                assert_eq!(load_ibss, load);
            }
            _ => panic!("unexpected command"),
        }
    }
}

#[test]
fn restore_and_revive_accept_automatic_download_and_shared_options() {
    for command in ["restore", "revive"] {
        let mut argv = vec![
            "zalivka",
            command,
            "--ecid",
            "1234",
            "--firmware-dir",
            "cache",
            "--identity",
            "63",
            "--transcript",
            "restore.jsonl",
            "--authorization-tokens",
            "tokens.plist",
            "--apple-connect-data",
            "connect.data",
        ];
        if command == "restore" {
            argv.push("--erase");
        }
        let args = match Command::try_parse_from(argv).unwrap() {
            Command::Restore { args, erase } => {
                assert!(erase);
                args
            }
            Command::Revive(args) => args,
            _ => panic!("wrong command"),
        };
        assert!(args.ipsw.is_none());
        assert_eq!(args.firmware_dir, Some(PathBuf::from("cache")));
        assert_eq!(args.ecid, 0x1234);
        assert_eq!(args.identity, Some(63));
        assert_eq!(args.transcript, Some(PathBuf::from("restore.jsonl")));
        assert_eq!(args.authorization_tokens, Some(PathBuf::from("tokens.plist")));
        assert_eq!(args.apple_connect_data, Some(PathBuf::from("connect.data")));
        assert_eq!(
            Command::try_parse_from(["zalivka", command, "--ecid", "1234"]).is_ok(),
            command == "revive"
        );
    }
}

#[test]
fn local_restore_and_revive_reject_cache_options() {
    for command in ["restore", "revive"] {
        let mut argv = vec!["zalivka", command, "local.ipsw", "--ecid", "1234"];
        if command == "restore" {
            argv.push("--erase");
        }
        let args = match Command::try_parse_from(&argv).unwrap() {
            Command::Restore { args, .. } | Command::Revive(args) => args,
            _ => panic!("wrong command"),
        };
        assert_eq!(args.ipsw, Some(PathBuf::from("local.ipsw")));
        argv.extend(["--firmware-dir", "cache"]);
        assert!(Command::try_parse_from(argv).is_err());
    }
    assert!(matches!(
        Command::try_parse_from(["zalivka", "fetch", "--ecid", "1234"]).unwrap(),
        Command::Fetch { .. }
    ));
}

#[test]
fn usb_pid_uses_one_optional_case_insensitive_prefix_and_rejects_zero() {
    for value in ["1227", "0x1227", "0X1227"] {
        assert_eq!(parse_pid(value).unwrap(), 0x1227);
    }
    for value in ["", "0", "0x", "+1227", "0x0x1227", "10000", " 1227"] {
        assert!(parse_pid(value).is_err(), "{value}");
    }
}

#[test]
fn usb_internet_commands_and_post_restore_sharing_are_rejected() {
    for command in ["status", "prepare", "share"] {
        assert!(Command::try_parse_from(["zalivka", "usb-internet", command]).is_err());
    }
    for command in ["restore", "revive"] {
        let mut args = vec!["zalivka", command, "--ecid", "2a"];
        if command == "restore" {
            args.push("--erase");
        }
        assert!(Command::try_parse_from(&args).is_ok());
        args.push("--share-internet");
        assert!(Command::try_parse_from(args).is_err());
    }
}

#[test]
fn plan_requires_exactly_one_target_in_any_argument_order() {
    let parse = |args: &[&str]| {
        Command::try_parse_from(
            ["zalivka", "plan", "firmware.ipsw"]
                .into_iter()
                .chain(args.iter().copied()),
        )
    };
    assert!(parse(&[]).is_err());
    assert!(parse(&["--identity", "0"]).is_ok());
    assert!(parse(&["--ecid", "2a"]).is_ok());
    assert!(parse(&["--identity", "0", "--ecid", "2a"]).is_err());
    assert!(parse(&["--ecid", "2a", "--identity", "0"]).is_err());
}

#[test]
fn planning_keys_require_a_filesystem_scan_and_never_enable_network_access() {
    let parse = |extra: &[&str]| {
        Command::try_parse_from(
            ["zalivka", "plan", "firmware.ipsw", "--identity", "0"]
                .into_iter()
                .chain(extra.iter().copied()),
        )
    };
    for key in ["--aea-key", "--aea-private-key"] {
        assert!(parse(&[key, "value"]).is_err());
        assert!(parse(&["--check-filesystems", key, "value"]).is_ok());
    }
    assert!(parse(&["--check-filesystems", "--aea-key", "00", "--aea-private-key", "k"]).is_err());
    assert!(parse(&["--check-filesystems", "--online"]).is_err());
}

#[test]
fn verification_requires_explicit_network_access_and_exclusive_aea_key_sources() {
    let parsed = Command::try_parse_from(["zalivka", "verify", "firmware.ipsw"]).unwrap();
    assert!(matches!(
        parsed,
        Command::Verify {
            online: false,
            aea_key: None,
            aea_private_key: None,
            ..
        }
    ));
    assert!(
        Command::try_parse_from([
            "zalivka",
            "verify",
            "firmware.ipsw",
            "--aea-key",
            "00",
            "--aea-private-key",
            "key.pem"
        ])
        .is_err()
    );
    let parsed =
        Command::try_parse_from(["zalivka", "verify", "firmware.ipsw", "--online"]).unwrap();
    assert!(matches!(parsed, Command::Verify { online: true, .. }));
}
