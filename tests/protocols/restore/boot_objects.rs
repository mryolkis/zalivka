use super::*;

#[test]
fn restored_boot_objects_honor_the_requested_chunk_bound_and_reject_invalid_sizes() {
    // Poorly compressible data forces many short reads from DEFLATE. Those
    // boundaries must not dictate the device's FileData frame size.
    let data: Vec<u8> = (0u32..6000).flat_map(|i| Sha384::digest(i.to_be_bytes())).collect();
    let file = fixture_compression(
        None,
        false,
        &[("source.bin", &data)],
        zip::CompressionMethod::Deflated,
    );
    let mut state = restore_state(file.path());
    manifest_mut(&mut context_mut(&mut state).restore.identity)
        .insert("Source".into(), component_entry("source.bin", &data));
    for (kind, name, size, maximum) in [
        ("SourceBootObjectV4", "Source", 131072u64.into(), 131072),
        ("SourceBootObjectV5", "Source", u64::MAX.into(), 131072),
        ("SourceBootObjectV3", "Source", 0u64.into(), 8192),
        ("PersonalizedBootObjectV3", "iBSS", 13u64.into(), 13),
        ("SourceBootObjectV4", "Source", (-1i64).into(), 0),
        ("PersonalizedBootObjectV3", "iBSS", false.into(), 0),
    ] {
        let mut handshake = syn_ack(62078, 1);
        handshake[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
        let (usb, output) = mock_mux(vec![version_packet(), handshake]);
        let session = Session::new(usb).unwrap();
        let mut main = session.connect(62078).unwrap();
        let result = state.serve(
            &session,
            &mut main,
            &wire::dict([
                ("DataType", kind.into()),
                ("Arguments", wire::dict([("ImageName", name.into()), ("DataChunkSize", size)])),
            ]),
        );
        let mut replies = mux_output(&output, 62078);
        if maximum == 0 {
            assert!(result.is_err());
            assert!(replies.get_ref().is_empty());
            continue;
        }
        result.unwrap();
        let mut received = Vec::new();
        loop {
            let reply = wire::receive(&mut replies).unwrap();
            if boolean(&reply, &["FileDataDone"]) {
                break;
            }
            let chunk = data_field(&reply, &["FileData"]);
            if name == "Source" {
                assert_eq!(chunk.len(), maximum.min(data.len() - received.len()));
            }
            assert!(!chunk.is_empty() && chunk.len() <= maximum);
            received.extend_from_slice(chunk);
        }
        assert_eq!(replies.position(), replies.get_ref().len() as u64);
        if name == "Source" {
            assert_eq!(received, data);
        } else {
            let signed = &state.context.restore;
            assert_eq!(
                received,
                state.ipsw.personalized(&signed.identity, name, &signed.ticket).unwrap()
            );
        }
    }
}

#[test]
fn streamed_boot_objects_only_send_done_after_successful_zip_crc_validation() {
    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        for size in [2 * 256 * 1024, 2 * 256 * 1024 + 123] {
            let image: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            for corrupt in [false, true] {
                let file =
                    fixture_compression(None, false, &[("rosetta.dmg", &image)], compression);
                if corrupt {
                    // Keep the payload valid, but make its central-directory CRC
                    // fail at EOF, after full blocks have already been delivered.
                    crate::test_support::corrupt_crc(file.path(), "rosetta.dmg");
                }
                let mut state = restore_state(file.path());
                manifest_mut(&mut context_mut(&mut state).restore.identity)
                    .insert("Cryptex1,RosettaOS".into(), component_entry("rosetta.dmg", &image));
                let mut handshake = syn_ack(62078, 1);
                handshake[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
                let (usb, output) = mock_mux(vec![version_packet(), handshake]);
                let session = Session::new(usb).unwrap();
                let mut main = session.connect(62078).unwrap();
                let result = state.serve(
                    &session,
                    &mut main,
                    &wire::dict([
                        ("DataType", "SourceBootObjectV4".into()),
                        ("Arguments", wire::dict([("ImageName", "Cryptex1,RosettaOS".into())])),
                    ]),
                );
                assert_eq!(result.is_err(), corrupt);
                if let Err(error) = result {
                    let message = format!("{error:#}");
                    assert!(
                        message.contains("Invalid checksum") || message.contains("CRC mismatch"),
                        "{message}"
                    );
                }
                let mut replies = mux_output(&output, 62078);
                let mut payload = Vec::new();
                let mut done = false;
                while replies.position() < replies.get_ref().len() as u64 {
                    let Ok(message) = wire::receive(&mut replies) else {
                        // A failed source may leave the last batched plist partial.
                        assert!(corrupt);
                        break;
                    };
                    if boolean(&message, &["FileDataDone"]) {
                        assert!(!done);
                        done = true;
                    } else {
                        assert!(!done);
                        payload.extend_from_slice(data_field(&message, &["FileData"]));
                    }
                }
                assert_eq!(done, !corrupt);
                assert!(!payload.is_empty());
                if corrupt {
                    assert!(image.starts_with(&payload));
                } else {
                    assert_eq!(payload, image);
                }
                assert_eq!(state.ipsw.read("Firmware/OS").unwrap(), im4p(b"test"));
            }
        }
    }
}

#[test]
fn source_objects_reject_bad_manifest_digests_even_when_the_zip_crc_is_valid() {
    let image = vec![0x31; 3 * 1024 * 1024 + 19];
    for (compression, version) in [
        (zip::CompressionMethod::Stored, "SourceBootObjectV3"),
        (zip::CompressionMethod::Deflated, "SourceBootObjectV4"),
        (zip::CompressionMethod::Deflated, "SourceBootObjectV5"),
    ] {
        let file = fixture_compression(None, false, &[("rosetta.dmg", &image)], compression);
        let mut state = restore_state(file.path());
        manifest_mut(&mut context_mut(&mut state).restore.identity)
            .insert("Cryptex1,RosettaOS".into(), component_entry("rosetta.dmg", b"original image"));
        let mut handshake = syn_ack(62078, 1);
        handshake[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
        let (usb, output) = mock_mux(vec![version_packet(), handshake]);
        let session = Session::new(usb).unwrap();
        let mut main = session.connect(62078).unwrap();
        let result = state.serve(
            &session,
            &mut main,
            &wire::dict([
                ("DataType", version.into()),
                ("Arguments", wire::dict([("ImageName", "Cryptex1,RosettaOS".into())])),
            ]),
        );
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("digest mismatch"), "{version}: {error}");
        let frames = mux_output(&output, 62078).into_inner();
        assert!(!frames.windows(b"FileDataDone".len()).any(|s| s == b"FileDataDone"));
    }
}

#[test]
fn captured_optional_global_manifest_request_completes_and_keeps_the_channel_usable() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    info_mut(&mut context_mut(&mut state).restore.identity.value)
        .insert("VariantSupportsGlobalSigning".into(), true.into());
    let (session, mut main, output) = mock_restored([]);
    let request: Value =
        serde_json::from_str(include_str!("../../fixtures/restored-26A434-global-manifest.json"))
            .unwrap();
    state.serve(&session, &mut main, &request).unwrap();
    let mut required = request.clone();
    dictionary_field_mut(&mut required, "Arguments")
        .insert("GlobalManifestOptional".into(), false.into());
    let error = state.serve(&session, &mut main, &required).unwrap_err();
    assert!(error.to_string().contains("IPSW is missing required global manifest"), "{error:#}");
    dictionary_field_mut(&mut required, "Arguments").remove("GlobalManifestOptional");
    assert!(state.serve(&session, &mut main, &required).is_err());
    state
        .serve(&session, &mut main, &wire::dict([("DataType", "RootTicket".into())]))
        .unwrap();
    let mut replies = mux_output(&output, 62078);
    assert_eq!(wire::receive(&mut replies).unwrap(), wire::dict([("FileDataDone", true.into())]));
    assert_eq!(
        wire::receive(&mut replies).unwrap(),
        wire::dict([("RootTicketData", Value::Data(ticket()))])
    );
    assert_eq!(replies.position(), replies.get_ref().len() as u64);
}

#[test]
fn global_manifests_use_request_variant_prefix_and_suffix_with_protocol_defaults() {
    let normal = b"normal global manifest";
    let cryptex = b"cryptex global manifest";
    let development = b"development global manifest";
    let file = fixture_files(
        None,
        false,
        &[
            ("Firmware/Manifests/restore/macOS Customer/apticket.j313ap.im4m", normal),
            ("Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.j313ap.im4m", cryptex),
            (
                "Firmware/Manifests/restore/macOS Customer/future/ticket.j313ap.dev.im4m",
                development,
            ),
        ],
    );
    let mut state = restore_state(file.path());
    context_mut(&mut state).recovery = Some(restore::SignedIdentity {
        identity: recovery_identity(),
        ticket: wire::dict([("ApImg4Ticket", Value::Data(ticket()))]),
    });
    let (session, mut main, output) = mock_restored([]);
    for (variant, prefix, suffix) in [
        ("macOS Customer", None, None),
        ("cryptex1/macOS Customer", None, None),
        ("macOS Customer", Some("future/ticket"), Some(".dev")),
        ("macOS Customer", Some("apticket"), Some("")),
    ] {
        let mut args = wire::dict([
            ("ImageName", "__GlobalManifest__".into()),
            ("Variant", variant.into()),
            ("IsRecoveryOS", true.into()),
        ]);
        for (key, value) in [("GlobalManifestPrefix", prefix), ("GlobalManifestSuffix", suffix)] {
            if let Some(value) = value {
                args.as_dictionary_mut().unwrap().insert(key.into(), value.into());
            }
        }
        state
            .serve(
                &session,
                &mut main,
                &wire::dict([("DataType", "SourceBootObjectV4".into()), ("Arguments", args)]),
            )
            .unwrap();
    }
    let mut replies = mux_output(&output, 62078);
    for expected in
        [normal.as_slice(), cryptex.as_slice(), development.as_slice(), normal.as_slice()]
    {
        assert_eq!(
            wire::get(&wire::receive(&mut replies).unwrap(), &["FileData"])
                .unwrap()
                .as_data()
                .unwrap(),
            expected
        );
        assert_eq!(
            wire::receive(&mut replies).unwrap(),
            wire::dict([("FileDataDone", true.into())])
        );
    }
    assert_eq!(replies.position(), replies.get_ref().len() as u64);
}

#[test]
fn optional_global_manifest_completes_without_data_but_required_manifest_must_exist() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([]);
    let request = |optional, suffix: &str| {
        wire::dict([
            ("DataType", "SourceBootObjectV4".into()),
            (
                "Arguments",
                wire::dict([
                    ("ImageName", "__GlobalManifest__".into()),
                    ("GlobalManifestPrefix", "apticket".into()),
                    ("Variant", "macOS Customer".into()),
                    ("GlobalManifestOptional", Value::Boolean(optional)),
                    ("GlobalManifestSuffix", suffix.into()),
                ]),
            ),
        ])
    };
    state.serve(&session, &mut main, &request(false, "")).unwrap();
    info_mut(&mut context_mut(&mut state).restore.identity.value)
        .insert("VariantSupportsGlobalSigning".into(), true.into());
    assert!(state.serve(&session, &mut main, &request(false, "")).is_err());
    state.serve(&session, &mut main, &request(true, "")).unwrap();
    assert!(state.serve(&session, &mut main, &request(true, "/../../escape")).is_err());
    let global = ticket();
    let with_manifest = fixture_files(
        None,
        false,
        &[("Firmware/Manifests/restore/macOS Customer/apticket.j313ap.im4m", &global)],
    );
    state.ipsw = Ipsw::open(with_manifest.path()).unwrap();
    state.serve(&session, &mut main, &request(false, "")).unwrap();
    let mut data = mux_output(&output, 62078);
    assert!(boolean(&wire::receive(&mut data).unwrap(), &["FileDataDone"]));
    assert!(boolean(&wire::receive(&mut data).unwrap(), &["FileDataDone"]));
    let file = wire::receive(&mut data).unwrap();
    assert_eq!(data_field(&file, &["FileData"]), global);
    assert!(boolean(&wire::receive(&mut data).unwrap(), &["FileDataDone"]));
}

#[test]
fn missing_optional_recovery_assets_are_reported_for_absent_or_unmatched_identities() {
    for recovery in [None, Some(recovery_identity())] {
        let file = fixture(None, false);
        let mut state = restore_state(file.path());
        context_mut(&mut state).recovery = recovery.map(|identity| restore::SignedIdentity {
            identity,
            ticket: wire::dict([("ApImg4Ticket", Value::Data(ticket()))]),
        });
        let (session, mut main, output) = mock_restored([]);
        for (kind, key) in [
            ("RecoveryOSFileAssetImage", "RecoveryOSUnknownComponent"),
            ("RecoveryOSFileAssetImage", "OtherPrefix"),
            ("RecoveryOSIBootFWFilesImages", ""),
        ] {
            let request = wire::dict([
                ("DataType", kind.into()),
                (
                    "Arguments",
                    wire::dict([("IsRecoveryOS", true.into()), ("FWOverrideKey", key.into())]),
                ),
            ]);
            state.serve(&session, &mut main, &request).unwrap();
        }
        let mut data = mux_output(&output, 62078);
        for _ in 0..3 {
            let reply = wire::receive(&mut data).unwrap();
            assert!(boolean(&reply, &["RecoveryOSNoAssetFound"]));
            assert!(wire::get(&reply, &["AdditionalBootImages"]).is_err());
        }
    }
}

#[test]
fn macos_27_source_v5_and_device_info_preflight_use_their_service_ports() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([syn_ack(23456, 2), syn_ack(23457, 3)]);
    state
        .serve(
            &session,
            &mut main,
            &wire::dict([
                ("DataType", "SourceBootObjectV5".into()),
                ("DataPort", 23456u64.into()),
                ("Arguments", wire::dict([("ImageName", "iBSS".into())])),
            ]),
        )
        .unwrap();
    state
        .serve(
            &session,
            &mut main,
            &wire::dict([
                ("DataType", "DeviceRestoreInfoPreflight".into()),
                ("DataPort", 23457u64.into()),
            ]),
        )
        .unwrap();
    let mut source = mux_output(&output, 23456);
    assert_eq!(
        wire::get(&wire::receive(&mut source).unwrap(), &["FileData"])
            .unwrap()
            .as_data()
            .unwrap(),
        im4p(b"test")
    );
    assert!(boolean(&wire::receive(&mut source).unwrap(), &["FileDataDone"]));
    assert_eq!(source.position(), source.get_ref().len() as u64);
    let mut preflight = mux_output(&output, 23457);
    assert!(wire::receive(&mut preflight).unwrap().as_dictionary().unwrap().is_empty());
    assert!(mux_output(&output, 62078).get_ref().is_empty());
    let options = restore::options(&identity()).unwrap();
    for kind in ["SourceBootObjectV5", "DeviceRestoreInfoPreflight"] {
        assert!(boolean(&options, &["SupportedDataTypes", kind]));
        assert!(boolean(&options, &["SupportedAsyncDataTypes", kind]));
    }
}
