use super::*;

#[test]
fn implemented_async_data_handlers_are_advertised() {
    let options = restore::options(&identity()).unwrap();
    for kind in [
        "URLAsset",
        "StreamedImageDecryptionKey",
        "SystemImageData",
        "RecoveryOSASRImage",
        "PersonalizedBootObjectV3",
        "FirmwareUpdaterData",
        "ReceiptManifest",
        "BuildIdentityDictV2",
        "BootabilityBundleV2",
        "SystemImageRootHash",
        "SystemImageCanonicalMetadata",
    ] {
        assert!(boolean(&options, &["SupportedAsyncDataTypes", kind]));
    }
    assert!(wire::get(&options, &["SupportedAsyncDataTypes", "BasebandData"]).is_err());
    let file = fixture(None, false);
    let state = restore_state(file.path());
    let (session, _main, output) = mock_restored([]);
    let mut requests = restore::AsyncRequests::new(&session);
    for kind in [
        "BasebandData",
        "FileData",
        "FileDataDone",
        "ProvisioningData",
        "FDRMemoryCommit",
        "FirmwareUpdaterDataV3",
    ] {
        assert!(wire::get(&options, &["SupportedDataTypes", kind]).is_ok());
        assert!(wire::get(&options, &["SupportedAsyncDataTypes", kind]).is_err());
        let error = requests
            .spawn(&state, wire::dict([("DataType", kind.into()), ("DataPort", 23456u64.into())]))
            .unwrap_err();
        assert!(error.to_string().contains("unsupported async data type"));
    }
    assert!(mux_output(&output, 23456).get_ref().is_empty());
}

#[test]
fn unsupported_data_requests_fail_before_opening_a_service_or_cancelling_control() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([]);
    let writes = output.lock().unwrap().len();
    for kind in ["UnknownData", "FirmwareUpdaterDataV3", "FileData"] {
        let error = state
            .serve(
                &session,
                &mut main,
                &wire::dict([("DataType", kind.into()), ("DataPort", 23456u64.into())]),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("unsupported restored DataType {kind}"))
        );
        assert_eq!(output.lock().unwrap().len(), writes);
    }
    main.write_all(b"control still works").unwrap();
}

#[test]
fn async_asr_keeps_control_and_component_channels_responsive_with_independent_zip_readers() {
    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let file = fixture_compression(None, false, &[], compression);
        let mut state = restore_state(file.path());
        state.ipsw.prepare_filesystem(&state.context.restore.identity).unwrap();
        let (usb, input, outgoing) = live_mux();
        input.send(version_packet()).unwrap();
        input.send(syn_ack(62078, 1)).unwrap();
        let session = Session::new(usb).unwrap();
        let mut main = session.connect(62078).unwrap();
        let mut requests = restore::AsyncRequests::new(&session);
        let asr_request =
            wire::dict([("DataType", "SystemImageData".into()), ("DataPort", 12345u64.into())]);
        requests.spawn(&state, asr_request.clone()).unwrap();
        assert!(
            Arc::get_mut(&mut state.context).is_none(),
            "active requests must share the immutable signing context"
        );
        // Reserve the port until the first transfer completes.
        assert!(
            requests
                .spawn(&state, asr_request)
                .unwrap_err()
                .to_string()
                .contains("already in use")
        );
        input.send(syn_ack(12345, 2)).unwrap();
        let initiate = wire::xml(&wire::dict([
            ("Command", "Initiate".into()),
            ("Checksum Chunks", true.into()),
        ]))
        .unwrap();
        input.send(tcp(12345, 2, 1, 1, 0x10, &initiate)).unwrap();
        let info = receive_mux_data(&outgoing, 12345, 1);
        let info = Value::from_reader(Cursor::new(info)).unwrap();
        assert_eq!(number_field(&info, &["Payload", "Size"]), im4p(b"test").len() as u64);
        // ASR is still waiting for Payload. Control traffic must be handled now.
        let mut progress = vec![];
        wire::send(&mut progress, &wire::dict([("MsgType", "ProgressMsg".into())])).unwrap();
        input.send(tcp(62078, 1, 1, 1, 0x10, &progress)).unwrap();
        main.set_read_timeout(Duration::from_secs(2));
        assert_eq!(
            wire::string(&wire::receive(&mut main).unwrap(), &["MsgType"]).unwrap(),
            "ProgressMsg"
        );
        state
            .serve(&session, &mut main, &wire::dict([("DataType", "ReceiptManifest".into())]))
            .unwrap();
        let mut expected_receipt = vec![];
        wire::send(
            &mut expected_receipt,
            &wire::dict([(
                "ReceiptManifest",
                Value::Dictionary(identity().manifest().unwrap().clone()),
            )]),
        )
        .unwrap();
        let control = receive_mux_data(&outgoing, 62078, expected_receipt.len());
        let receipt = wire::receive(&mut Cursor::new(control)).unwrap();
        assert_eq!(
            wire::get(&receipt, &["ReceiptManifest"]).unwrap().as_dictionary().unwrap(),
            identity().manifest().unwrap()
        );
        // A second worker reads a personalized component from the same IPSW.
        requests
            .spawn(
                &state,
                wire::dict([
                    ("DataType", "PersonalizedBootObjectV3".into()),
                    ("DataPort", 23456u64.into()),
                    ("Arguments", wire::dict([("ImageName", "iBSS".into())])),
                ]),
            )
            .unwrap();
        // The ASR reader can pump packets for every channel. Do not send the
        // SYN-ACK before the component worker has actually opened its channel.
        loop {
            let bytes = outgoing.recv_timeout(Duration::from_secs(3)).unwrap();
            let packet = mux::decode_packet(&bytes, 2).unwrap();
            if packet.protocol == 6
                && packet.payload[13] == 2
                && u16::from_be_bytes(packet.payload[2..4].try_into().unwrap()) == 23456
            {
                let source = u16::from_be_bytes(packet.payload[..2].try_into().unwrap());
                input.send(syn_ack(23456, source)).unwrap();
                break;
            }
        }
        let expected = state
            .ipsw
            .personalized(&identity(), "iBSS", &state.context.restore.ticket)
            .unwrap();
        let mut expected_frames = vec![];
        wire::send_binary(&mut expected_frames, &wire::dict([("FileData", Value::Data(expected))]))
            .unwrap();
        wire::send(&mut expected_frames, &wire::dict([("FileDataDone", true.into())])).unwrap();
        assert_eq!(receive_mux_data(&outgoing, 23456, expected_frames.len()), expected_frames);
        // Complete ASR only after the other channels have both made progress.
        let payload = wire::xml(&wire::dict([("Command", "Payload".into())])).unwrap();
        input
            .send(tcp(12345, 2, 1 + initiate.len() as u32, 1, 0x10, &payload))
            .unwrap();
        let image = im4p(b"test");
        let expected = [image.as_slice(), sha1::Sha1::digest(&image).as_slice()].concat();
        assert_eq!(receive_mux_data(&outgoing, 12345, expected.len()), expected);
        requests.finish().unwrap();
        assert!(
            Arc::get_mut(&mut state.context).is_some(),
            "completed requests must release their signing context"
        );
    }
}

#[test]
fn async_ticket_requests_keep_restore_and_recovery_signatures_distinct() {
    let file = fixture(Some(recovery_identity()), false);
    let mut state = restore_state(file.path());
    let recovery_ticket = b"separate recoveryOS signature";
    context_mut(&mut state).recovery = Some(restore::SignedIdentity {
        identity: recovery_identity(),
        ticket: wire::dict([("ApImg4Ticket", Value::Data(recovery_ticket.to_vec()))]),
    });
    // Both replies are already in memory. An invalid archive must not trigger
    // a synchronous ZIP read on the control channel.
    std::fs::write(file.path(), b"no longer an IPSW").unwrap();
    let (usb, output) = mock_mux(vec![version_packet(), syn_ack(23456, 1), syn_ack(34567, 2)]);
    let session = Session::new(usb).unwrap();
    let mut requests = restore::AsyncRequests::new(&session);
    for (kind, port, expected) in [
        ("RecoveryOSRootTicketData", 23456, recovery_ticket.as_slice()),
        ("RootTicket", 34567, tss::ticket(&state.context.restore.ticket).unwrap()),
    ] {
        requests
            .spawn(
                &state,
                wire::dict([
                    ("DataType", kind.into()),
                    ("DataPort", u64::from(port).into()),
                    ("Arguments", wire::dict([("IsRecoveryOS", true.into())])),
                ]),
            )
            .unwrap();
        requests.finish().unwrap();
        let reply = wire::receive(&mut mux_output(&output, port)).unwrap();
        assert_eq!(wire::get(&reply, &["RootTicketData"]).unwrap().as_data(), Some(expected));
    }
}

#[test]
fn async_component_reader_checks_the_archive_before_sending_any_payload() {
    let file = fixture(None, false);
    let state = restore_state(file.path());
    let replacement = fixture(Some(recovery_identity()), false);
    std::fs::copy(replacement.path(), file.path()).unwrap();
    let (usb, output) = mock_mux(vec![version_packet(), syn_ack(23456, 1)]);
    let session = Session::new(usb).unwrap();
    let mut requests = restore::AsyncRequests::new(&session);
    requests
        .spawn(
            &state,
            wire::dict([
                ("DataType", "PersonalizedBootObjectV3".into()),
                ("DataPort", 23456u64.into()),
                ("Arguments", wire::dict([("ImageName", "iBSS".into())])),
            ]),
        )
        .unwrap();
    let error = requests.finish().unwrap_err();
    assert!(format!("{error:#}").contains("BuildManifest changed"));
    assert!(mux_output(&output, 23456).get_ref().is_empty());
}

#[test]
fn async_recovery_asr_selects_recovery_image_and_uses_its_explicit_port() {
    let image = b"separate recoveryOS image";
    let mut recovery = recovery_identity();
    manifest_mut(&mut recovery).insert("OS".into(), component_entry("recovery.dmg", image));
    let file = fixture_files(Some(recovery.clone()), false, &[("recovery.dmg", image)]);
    let mut state = restore_state(file.path());
    context_mut(&mut state).recovery = Some(restore::SignedIdentity {
        identity: recovery,
        ticket: wire::dict([("ApImg4Ticket", Value::Data(ticket()))]),
    });
    let initiate = wire::xml(&wire::dict([("Command", "Initiate".into())])).unwrap();
    let payload = wire::xml(&wire::dict([("Command", "Payload".into())])).unwrap();
    let (usb, output) = mock_mux(vec![
        version_packet(),
        syn_ack(34567, 1),
        tcp(34567, 1, 1, 1, 0x10, &[initiate, payload].concat()),
    ]);
    let session = Session::new(usb).unwrap();
    let mut requests = restore::AsyncRequests::new(&session);
    requests
        .spawn(
            &state,
            wire::dict([("DataType", "RecoveryOSASRImage".into()), ("DataPort", 34567u64.into())]),
        )
        .unwrap();
    requests.finish().unwrap();
    let mut data = mux_output(&output, 34567);
    let info = wire::receive_xml(&mut data).unwrap();
    assert_eq!(number_field(&info, &["Payload", "Size"]), image.len() as u64);
    let mut body = vec![];
    data.read_to_end(&mut body).unwrap();
    assert_eq!(body, image);
}

#[test]
fn async_requests_reject_invalid_ports_and_propagate_worker_failure_to_the_control_channel() {
    let file = fixture(None, false);
    let state = restore_state(file.path());
    let (session, mut main, _) = mock_restored([syn_ack(23456, 2)]);
    let mut requests = restore::AsyncRequests::new(&session);
    for port in [0, 62078, 65536] {
        assert!(
            requests
                .spawn(
                    &state,
                    wire::dict([
                        ("DataType", "RootTicket".into()),
                        ("DataPort", (port as u64).into()),
                    ])
                )
                .is_err()
        );
    }
    assert!(
        requests
            .spawn(&state, wire::dict([("DataType", "RootTicket".into())]))
            .is_err()
    );
    assert!(
        requests
            .spawn(
                &state,
                wire::dict([("DataType", "Unknown".into()), ("DataPort", 23456u64.into()),])
            )
            .is_err()
    );
    main.write_all(b"still connected").unwrap();
    requests
        .spawn(
            &state,
            wire::dict([
                ("DataType", "PersonalizedBootObjectV3".into()),
                ("DataPort", 23456u64.into()),
                ("Arguments", wire::dict([("ImageName", "MissingFirmware".into())])),
            ]),
        )
        .unwrap();
    let error = requests.finish().unwrap_err();
    assert!(
        error.to_string().contains("PersonalizedBootObjectV3")
            && error.to_string().contains("23456")
    );
    assert!(
        error
            .chain()
            .skip(1)
            .any(|cause| cause.to_string().contains("MissingFirmware"))
    );
    assert!(main.write_all(b"session was cancelled").is_err());
}

#[test]
fn async_completion_releases_ports_and_leaves_the_control_channel_available() {
    let file = fixture(None, false);
    let state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([syn_ack(23456, 2), syn_ack(23456, 3)]);
    let mut requests = restore::AsyncRequests::new(&session);
    for _ in 0..2 {
        requests
            .spawn(
                &state,
                wire::dict([("DataType", "RootTicket".into()), ("DataPort", 23456u64.into())]),
            )
            .unwrap();
        requests.finish().unwrap();
        requests.check().unwrap();
        main.write_all(b"control is still connected").unwrap();
    }
    requests.finish().unwrap();
    let mut replies = mux_output(&output, 23456);
    for _ in 0..2 {
        let reply = wire::receive(&mut replies).unwrap();
        assert_eq!(
            data_field(&reply, &["RootTicketData"]),
            tss::ticket(&state.context.restore.ticket).unwrap()
        );
    }
    assert_eq!(replies.position(), replies.get_ref().len() as u64);
}

fn outgoing_data(bytes: &[u8], port: u16) -> &[u8] {
    if bytes[..4] == 0u32.to_be_bytes() {
        return &[]; // The initial version packet still has the v1 header.
    }
    let packet = mux::decode_packet(bytes, 2).unwrap();
    if packet.protocol == 6
        && packet.payload.len() >= 20
        && u16::from_be_bytes(packet.payload[2..4].try_into().unwrap()) == port
    {
        &packet.payload[20..]
    } else {
        &[]
    }
}

fn receive_mux_data(output: &mpsc::Receiver<Vec<u8>>, port: u16, length: usize) -> Vec<u8> {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut bytes = vec![];
    while bytes.len() < length {
        let packet = output
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .expect("restore worker stopped producing data");
        bytes.extend_from_slice(outgoing_data(&packet, port));
    }
    bytes
}

#[test]
fn identity_independent_requests_do_not_require_recovery_firmware() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (usb, output) = mock_mux(vec![version_packet(), syn_ack(restore::RESTORED_PORT, 1)]);
    let session = Session::new(usb).unwrap();
    let mut main = session.connect(restore::RESTORED_PORT).unwrap();
    let arguments = wire::dict([("IsRecoveryOS", true.into())]);
    for kind in [
        "FDRTrustData",
        "FirmwareUpdaterPreflight",
        "DeviceRestoreInfoPreflight",
        "RootTicket",
    ] {
        state
            .serve(
                &session,
                &mut main,
                &wire::dict([("DataType", kind.into()), ("Arguments", arguments.clone())]),
            )
            .unwrap();
    }
    let mut replies = mux_output(&output, restore::RESTORED_PORT);
    for _ in 0..3 {
        assert!(wire::dictionary(&wire::receive(&mut replies).unwrap()).unwrap().is_empty());
    }
    assert_eq!(
        wire::receive(&mut replies).unwrap(),
        wire::dict([("RootTicketData", Value::Data(ticket()))])
    );
    assert_eq!(replies.position(), replies.get_ref().len() as u64);

    // An invalid asset URL must reach the network decoder without requiring an
    // unrelated RecoveryOS identity. This test never performs a network request.
    for kind in ["URLAsset", "StreamedImageDecryptionKey"] {
        let error = state
            .serve(
                &session,
                &mut main,
                &wire::dict([
                    ("DataType", kind.into()),
                    (
                        "Arguments",
                        wire::dict([
                            ("IsRecoveryOS", true.into()),
                            ("RequestURL", "https://invalid.example/asset".into()),
                            ("RequestMethod", "GET".into()),
                        ]),
                    ),
                ]),
            )
            .unwrap_err();
        assert!(error.to_string().contains("Apple distribution host"), "{kind}: {error:#}");
    }
    // Requests which actually consume recovery firmware must still fail.
    for kind in [
        "BuildIdentityDict",
        "ReceiptManifest",
        "KernelCache",
        "RecoveryOSRootTicketData",
    ] {
        assert!(
            state
                .serve(
                    &session,
                    &mut main,
                    &wire::dict([("DataType", kind.into()), ("Arguments", arguments.clone())]),
                )
                .is_err(),
            "{kind} accepted missing recovery firmware"
        );
    }
}
