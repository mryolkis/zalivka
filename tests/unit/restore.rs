use super::{
    boot::{IBootStep, iboot_stages, reconnect_after_ibss},
    connection::confirm_restore_service,
    session::{acknowledge_final_status, finish_final_status, wait_for_restore_close},
    *,
};
use crate::{
    dfu,
    mux::{self, PacketTransport, Session},
    test_mux::{self, syn_ack, version_packet},
    test_support::{
        Scripted as Usb, boolean, data_field, info_mut, manifest_mut, number_field,
        payloads as bytes_on,
    },
};
use std::{
    collections::{HashSet, VecDeque},
    io::{Cursor, Read, Write},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[path = "restore/events.rs"]
mod events_tests;
#[path = "restore/session.rs"]
mod session_tests;
#[path = "restore/transfers.rs"]
mod transfers_tests;

#[test]
fn reconnection_rechecks_hardware_and_security_before_sending_firmware() {
    let device =
        DeviceInfo::parse("ECID:1234 CPID:8103 BDID:0a SDOM:01 CPFM:03", Mode::Dfu).unwrap();
    super::boot::validate_reconnected_device(&device, &device).unwrap();
    for changed in [
        "ECID:1235 CPID:8103 BDID:0a SDOM:01 CPFM:03",
        "ECID:1234 CPID:8104 BDID:0a SDOM:01 CPFM:03",
        "ECID:1234 CPID:8103 BDID:0b SDOM:01 CPFM:03",
        "ECID:1234 CPID:8103 BDID:0a SDOM:02 CPFM:03",
        "ECID:1234 CPID:8103 BDID:0a SDOM:01 CPFM:01",
    ] {
        let changed = DeviceInfo::parse(changed, Mode::Recovery).unwrap();
        assert!(super::boot::validate_reconnected_device(&device, &changed).is_err());
    }
}

#[test]
fn data_ports_require_explicit_asr_ports_and_keep_all_bounds() {
    use super::data_type::DataType;
    for kind in [DataType::Asr, DataType::RecoveryAsr, DataType::Asset, DataType::BuildIdentity] {
        for port in [None, Some(0u64.into()), Some(23456u64.into()), Some(65535u64.into())] {
            let mut message = wire::dict([] as [(&str, Value); 0]);
            if let Some(port) = port {
                message.as_dictionary_mut().unwrap().insert("DataPort".into(), port);
            }
            let explicit = wire::data_port(&message, 0).unwrap();
            let required = matches!(kind, DataType::Asr | DataType::RecoveryAsr);
            if required && explicit == 0 {
                assert!(kind.data_port(&message, false).is_err());
            } else {
                assert_eq!(kind.data_port(&message, false).unwrap(), explicit);
            }
            assert_eq!(kind.data_port(&message, true).is_ok(), explicit != 0);
        }
        for port in [(-1i64).into(), 65536u64.into(), true.into(), "invalid".into()] {
            let message = wire::dict([("DataPort", port)]);
            for asynchronous in [false, true] {
                assert!(
                    format!("{:#}", kind.data_port(&message, asynchronous).unwrap_err())
                        .contains("DataPort")
                );
            }
        }
        assert!(
            kind.data_port(&wire::dict([("DataPort", u64::from(RESTORED_PORT).into())]), true)
                .is_err()
        );
    }
}

pub(super) fn j313_identity() -> Identity {
    Identity::new(
        3,
        serde_json::from_str(include_str!("../fixtures/j313-26A434-iboot.json")).unwrap(),
    )
}

fn stage_transcript(id: &Identity, stage1: bool) -> Vec<String> {
    let [first, second] = iboot_stages(id).unwrap();
    (if stage1 { first } else { second })
        .into_iter()
        .map(|step| match step {
            IBootStep::Component(name) => format!("upload {name}"),
            IBootStep::Command(command) => command.into(),
        })
        .collect()
}

#[test]
fn global_manifest_paths_preserve_namespaces_from_the_request() {
    let id = j313_identity();
    for (args, expected) in [
        (
            wire::dict([("Variant", "macOS Customer".into())]),
            "Firmware/Manifests/restore/macOS Customer/apticket.j313ap.im4m",
        ),
        (
            wire::dict([("Variant", "cryptex1/macOS Customer".into())]),
            "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.j313ap.im4m",
        ),
        (
            wire::dict([
                ("Variant", "macOS Customer".into()),
                ("GlobalManifestPrefix", "centauri/centauri".into()),
            ]),
            "Firmware/Manifests/restore/macOS Customer/centauri/centauri.j313ap.im4m",
        ),
    ] {
        let message = wire::dict([("Arguments", args)]);
        assert_eq!(
            images::boot_object_path(&id, "__GlobalManifest__", &message).unwrap(),
            expected
        );
    }
}

#[test]
fn j313_bootstrap_order_matches_macos_host_on_both_stages() {
    // The fixture is the flags/paths of identity 3 in the real 26A434 IPSW.
    // Expected ordering comes from MobileDevice 1860.2.5.100.2, not Manifest order.
    let id = j313_identity();
    assert_eq!(
        stage_transcript(&id, true),
        [
            "upload RestoreANS",
            "firmware",
            "setenv auto-boot false",
            "saveenv",
            "setenvnp boot-args rd=md0 nand-enable-reformat=1 -progress -restore",
            "upload RestoreDCP",
            "firmware",
            "upload RestoreLogo",
            "setpicture 4",
            "bgcolor 0 0 0",
            "upload Ap,RestoreCIO",
            "firmware",
            "upload Ap,RestoreTMU",
            "firmware",
        ]
    );
    assert_eq!(
        stage_transcript(&id, false),
        [
            "upload RestoreLogo",
            "setpicture 4",
            "bgcolor 0 0 0",
            "setenv auto-boot false",
            "saveenv",
            "setenvnp boot-args rd=md0 nand-enable-reformat=1 -progress -restore",
            "upload iBootData",
            "firmware",
            "upload ANE",
            "firmware",
            "upload AOP",
            "firmware",
            "upload AVE",
            "firmware",
            "upload Ap,RestoreDCP2",
            "firmware",
            "upload Ap,RestoreSecurePageTableMonitor",
            "firmware",
            "upload Ap,RestoreTrustedExecutionMonitor",
            "firmware",
            "upload GFX",
            "firmware",
            "upload ISP",
            "firmware",
            "upload PMP",
            "firmware",
            "upload RestoreTrustCache",
            "firmware",
            "upload SIO",
            "firmware",
        ]
    );
    for stage1 in [true, false] {
        let steps = stage_transcript(&id, stage1);
        let names: Vec<_> = steps.iter().filter(|s| s.starts_with("upload ")).collect();
        let unique: HashSet<_> = names.iter().collect();
        assert_eq!(names.len(), unique.len(), "a priority component was sent twice");
        assert!(
            !steps
                .iter()
                .any(|s| s.contains("iBEC") || s.contains("RestoreKernelCache"))
        );
    }
}

#[test]
fn iboot_steps_depend_on_declared_types_instead_of_component_names() {
    let mut id = j313_identity();
    let before = [stage_transcript(&id, true), stage_transcript(&id, false)];
    let entries = manifest_mut(&mut id);
    let names = entries.keys().cloned().collect::<Vec<_>>();
    let mut renamed = std::collections::BTreeMap::new();
    for (index, name) in names.into_iter().enumerate() {
        let value = entries.remove(&name).unwrap();
        let new = format!("UnlistedComponent{index:02}");
        entries.insert(new.clone(), value);
        renamed.insert(name, new);
    }
    for (stage1, expected) in [true, false].into_iter().zip(before) {
        let expected = expected
            .into_iter()
            .map(|step| {
                step.strip_prefix("upload ")
                    .map(|name| format!("upload {}", renamed[name]))
                    .unwrap_or(step)
            })
            .collect::<Vec<_>>();
        assert_eq!(stage_transcript(&id, stage1), expected);
    }
    let entries = manifest_mut(&mut id);
    info_mut(entries.get_mut(&renamed["RestoreDCP"]).unwrap()).remove("Img4PayloadType");
    assert!(iboot_stages(&id).is_err());
}

#[test]
fn update_boot_args_are_repeated_without_enabling_reformat() {
    let mut id = j313_identity();
    info_mut(&mut id.value).insert("RestoreBehavior".into(), "Update".into());
    for stage1 in [true, false] {
        let steps = stage_transcript(&id, stage1);
        assert!(steps.iter().any(|s| s == "setenvnp boot-args rd=md0 -progress -restore"));
        assert!(!steps.iter().any(|s| s.contains("reformat")));
    }
}

#[test]
fn restore_options_reject_unknown_or_malformed_behaviors() {
    let mut id = j313_identity();
    for value in ["".into(), "Unknown".into(), true.into()] {
        info_mut(&mut id.value).insert("RestoreBehavior".into(), value);
        assert!(id.behavior().is_err());
        assert!(options(&id).is_err());
        assert!(boot_arguments(&id).is_err());
    }
}

#[test]
fn bootstrap_respects_stage_flags_and_defers_logo_until_present_dcp() {
    let mut id = j313_identity();
    let manifest = manifest_mut(&mut id);
    for name in ["RestoreANS", "RestoreDCP"] {
        let info = info_mut(&mut manifest[name]);
        info.insert("IsLoadedByiBootStage1".into(), false.into());
        info.insert("IsLoadedByiBoot".into(), true.into());
    }
    let first = stage_transcript(&id, true);
    assert!(!first.iter().any(|s| matches!(
        s.as_str(),
        "upload RestoreANS" | "upload RestoreDCP" | "upload RestoreLogo"
    )));
    let second = stage_transcript(&id, false);
    assert_eq!(
        &second[..12],
        [
            "upload RestoreANS",
            "firmware",
            "setenv auto-boot false",
            "saveenv",
            "setenvnp boot-args rd=md0 nand-enable-reformat=1 -progress -restore",
            "upload iBootData",
            "firmware",
            "upload RestoreDCP",
            "firmware",
            "upload RestoreLogo",
            "setpicture 4",
            "bgcolor 0 0 0",
        ]
    );
    manifest_mut(&mut id).remove("RestoreLogo");
    assert!(!stage_transcript(&id, false).iter().any(|s| s.contains("RestoreLogo")
        || s.starts_with("setpicture")
        || s.starts_with("bgcolor")));
}

fn bootx_error() -> anyhow::Error {
    anyhow::Error::from(std::io::Error::from_raw_os_error(2))
        .context("Apple USB IOCTL 0x2200a0")
        .context("sending iBoot command \"bootx\"")
}

#[test]
fn bootx_usb_failure_requires_a_confirmed_restore_service() {
    let mut attempts = 0;
    let service = confirm_restore_service(Some(bootx_error()), || {
        attempts += 1;
        Ok("validated restored")
    })
    .unwrap();
    assert_eq!(service, "validated restored");
    assert_eq!(attempts, 1);
}

#[test]
fn bootx_failure_preserves_the_usb_error_if_the_service_is_missing_or_wrong() {
    for failure in [
        "no USB multiplex interface found",
        "not the restored service",
        "restore service ECID mismatch",
        "restore service chip mismatch",
        "restore service board mismatch",
    ] {
        let error =
            confirm_restore_service(Some(bootx_error()), || Err::<(), _>(anyhow::anyhow!(failure)))
                .unwrap_err();
        assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().raw_os_error(), Some(2));
        let message = format!("{error:#}");
        for text in [failure, "bootx", "0x2200a0", "re-enter DFU"] {
            assert!(message.contains(text), "{message}");
        }
    }
}

#[test]
fn accepted_bootx_still_requires_the_restore_service() {
    confirm_restore_service(None, || Ok(())).unwrap();
    let error = confirm_restore_service(None, || {
        Err::<(), _>(anyhow::anyhow!("restore service ECID mismatch"))
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "restore service ECID mismatch");
}

fn ibss_reset_error() -> anyhow::Error {
    anyhow::Error::from(std::io::Error::from_raw_os_error(2))
        .context("Apple USB IOCTL 0x22000c")
        .context(dfu::ResetFailure)
        .context("uploading iBSS")
}

#[test]
fn ibss_reset_error_continues_only_after_confirmed_recovery() {
    for initial_mode in [None, Some(Mode::Recovery)] {
        let mut attempts = 0;
        let usb = reconnect_after_ibss(Err(ibss_reset_error()), initial_mode, |mode| {
            attempts += 1;
            assert_eq!(mode, Some(Mode::Recovery));
            Ok("connected")
        })
        .unwrap();
        assert_eq!(usb, "connected");
        assert_eq!(attempts, 1);
    }
}

#[test]
fn ibss_missing_recovery_preserves_the_reset_failure() {
    let error = reconnect_after_ibss(Err(ibss_reset_error()), None, |mode| {
        assert_eq!(mode, Some(Mode::Recovery));
        Err::<(), _>(anyhow::anyhow!("device did not reconnect after boot stage"))
    })
    .unwrap_err();
    assert!(error.is::<dfu::ResetFailure>());
    assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().raw_os_error(), Some(2));
    let message = format!("{error:#}");
    for text in ["re-enter DFU", "did not reconnect", "uploading iBSS", "0x22000c"] {
        assert!(message.contains(text), "{message}");
    }
}

#[test]
fn ibss_transfer_failure_stops_without_waiting_for_recovery() {
    let error = reconnect_after_ibss(
        Err(anyhow::anyhow!("short DFU control write")),
        None,
        |_| -> Result<()> { panic!("must not reconnect after an incomplete upload") },
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "short DFU control write");
}

#[test]
fn ibss_success_preserves_the_expected_mode_and_connection_error() {
    for mode in [None, Some(Mode::Recovery)] {
        reconnect_after_ibss(Ok(()), mode, |expected| {
            assert_eq!(expected, mode);
            Ok(())
        })
        .unwrap();
    }
    let error =
        reconnect_after_ibss(Ok(()), None, |_| Err::<(), _>(anyhow::anyhow!("connection failed")))
            .unwrap_err();
    assert_eq!(error.to_string(), "connection failed");
    assert!(!error.is::<dfu::ResetFailure>());
}

fn tcp(seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    tcp_on(1234, 1, seq, flags, data)
}

fn tcp_on(port: u16, local: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    test_mux::tcp(port, local, seq, 1, flags, data)
}

#[test]
fn recorded_final_status_does_not_advertise_socket_eof_on_raw_usb_mux() {
    let captured: Value =
        serde_json::from_str(include_str!("../fixtures/restored-final-status-26A434.json"))
            .unwrap();
    validate_final_status(&captured).unwrap();
    let output = Arc::new(Mutex::new(vec![]));
    let session = Session::new(Usb {
        input: vec![version_packet(), syn_ack(RESTORED_PORT, 1)].into(),
        output: output.clone(),
    })
    .unwrap();
    let mut main = session.connect(RESTORED_PORT).unwrap();
    acknowledge_final_status(&mut main).unwrap();
    assert_eq!(
        wire::receive(&mut Cursor::new(bytes_on(&output, RESTORED_PORT))).unwrap(),
        wire::dict([("MsgType", "ReceivedFinalStatusMsg".into())])
    );
    drop(main);
    let sent = output.lock().unwrap();
    assert!(sent.iter().skip(2).all(|b| {
        let p = mux::decode_packet(b, 2).unwrap();
        p.protocol != 6 || p.payload[13] & 1 == 0
    }));
}

#[test]
fn final_status_attempts_ack_after_worker_failure_and_preserves_the_original_error() {
    let status = wire::dict([("MsgType", "StatusMsg".into()), ("Status", 0i64.into())]);
    let mut output = Vec::new();
    let error = finish_final_status(&mut output, &status, || {
        Err(anyhow::anyhow!("asynchronous image transfer failed"))
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "asynchronous image transfer failed");
    assert_eq!(
        wire::receive(&mut Cursor::new(output)).unwrap(),
        wire::dict([("MsgType", "ReceivedFinalStatusMsg".into())])
    );

    for code in [0i64, 6] {
        let status = wire::dict([("MsgType", "StatusMsg".into()), ("Status", code.into())]);
        let mut attempted = false;
        struct BrokenAck<'a>(&'a mut bool);
        impl Write for BrokenAck<'_> {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                *self.0 = true;
                Err(std::io::Error::other("acknowledgement failed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let error = finish_final_status(&mut BrokenAck(&mut attempted), &status, || {
            assert_eq!(code, 0, "failed final status must not wait for workers");
            Err(anyhow::anyhow!("asynchronous image transfer failed"))
        })
        .unwrap_err();
        assert!(attempted);
        assert!(error.to_string().contains(if code == 0 {
            "asynchronous image transfer failed"
        } else {
            "restored failed"
        }));
    }
}

#[test]
fn successful_final_status_requires_workers_and_acknowledgement() {
    let status = wire::dict([("MsgType", "StatusMsg".into()), ("Status", 0i64.into())]);
    let mut finished = false;
    let mut output = Vec::new();
    finish_final_status(&mut output, &status, || {
        finished = true;
        Ok(())
    })
    .unwrap();
    assert!(finished);
    assert_eq!(
        wire::receive(&mut Cursor::new(output)).unwrap(),
        wire::dict([("MsgType", "ReceivedFinalStatusMsg".into())])
    );
    assert!(
        finish_final_status(&mut std::io::Cursor::new(&mut [0u8; 0][..]), &status, || Ok(()))
            .is_err()
    );
}

#[test]
fn final_ack_waits_for_peer_close_and_drains_trailing_bytes_without_fin() {
    let output = Arc::new(Mutex::new(vec![]));
    let session = Session::new(Usb {
        input: vec![
            version_packet(),
            syn_ack(RESTORED_PORT, 1),
            tcp_on(RESTORED_PORT, 1, 1, 0x10, b"tail"),
            tcp_on(RESTORED_PORT, 1, 5, 0x04, &[]),
        ]
        .into(),
        output: output.clone(),
    })
    .unwrap();
    let mut main = session.connect(RESTORED_PORT).unwrap();
    let previous_timeout = main.read_timeout();
    acknowledge_final_status(&mut main).unwrap();
    wait_for_restore_close(&mut main, &session, Duration::from_secs(1)).unwrap();
    assert_eq!(main.read_timeout(), previous_timeout);
    assert_eq!(main.read(&mut [0; 1]).unwrap(), 0);
    let sent = output.lock().unwrap();
    // No host FIN or RST is sent before we have observed the device close.
    assert!(sent.iter().skip(2).all(|b| {
        let packet = mux::decode_packet(b, 2).unwrap();
        packet.protocol != 6 || packet.payload[13] & 5 == 0
    }));
}

#[test]
fn restore_close_requires_peer_close_or_physical_usb_removal() {
    struct ClosingUsb {
        input: VecDeque<Vec<u8>>,
        removed: bool,
    }
    impl PacketTransport for ClosingUsb {
        fn write_packet(&mut self, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn read_packet(&mut self) -> Result<Vec<u8>> {
            if let Some(packet) = self.input.pop_front() {
                return Ok(packet);
            }
            if self.removed {
                return Err(nusb::transfer::TransferError::Disconnected.into());
            }
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "device stayed connected").into())
        }
    }
    for removed in [false, true] {
        let session = Session::new(ClosingUsb {
            input: vec![version_packet(), syn_ack(RESTORED_PORT, 1)].into(),
            removed,
        })
        .unwrap();
        let mut main = session.connect(RESTORED_PORT).unwrap();
        acknowledge_final_status(&mut main).unwrap();
        let previous_timeout = main.read_timeout();
        let result = wait_for_restore_close(&mut main, &session, Duration::from_secs(1));
        assert_eq!(result.is_ok(), removed, "{result:?}");
        assert_eq!(session.disconnected(), removed);
        assert_eq!(main.read_timeout(), previous_timeout);
    }
}
