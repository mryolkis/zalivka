use super::*;

#[test]
fn personalized_data_enables_early_iboot_dcp_and_keeps_ean_separate() {
    // restored's copy_ibfw_ean checks this key's presence before requesting
    // ImageType=IsiBootEANFirmware. Protocol compatibility alone permits its
    // absence because it is optional, silently skipping early DCP firmware.
    assert!(boolean(&restore::supported_data_types(), &["PersonalizedData"]));
    let dcp = im4p(b"dcpf");
    let restore_dcp = im4p(b"rdcp");
    let file = fixture_files(
        None,
        false,
        &[("Firmware/dcp.im4p", &dcp), ("Firmware/rdcp.im4p", &restore_dcp)],
    );
    let mut state = restore_state(file.path());
    let manifest = manifest_mut(&mut context_mut(&mut state).restore.identity);
    for (name, path, bytes, early, fud, stage1) in [
        ("DCP", "Firmware/dcp.im4p", &dcp, true, false, false),
        ("Ap,DCP2", "Firmware/dcp.im4p", &dcp, false, true, false),
        ("RestoreDCP", "Firmware/rdcp.im4p", &restore_dcp, false, false, true),
    ] {
        let mut entry = component_entry(path, bytes);
        let info = info_mut(&mut entry);
        info.remove("Personalize");
        info.insert("IsiBootEANFirmware".into(), early.into());
        info.insert("IsFUDFirmware".into(), fud.into());
        info.insert("IsLoadedByiBootStage1".into(), stage1.into());
        manifest.insert(name.into(), entry);
    }
    let (session, mut main, output) = mock_restored([]);
    for (kind, args) in [
        ("EANData", wire::dict([("EANImageList", true.into())])),
        (
            "PersonalizedData",
            wire::dict([("ImageList", true.into()), ("ImageType", "IsiBootEANFirmware".into())]),
        ),
        (
            "PersonalizedBootObjectV3",
            wire::dict([("ImageName", "DCP".into()), ("IsRecoveryOS", false.into())]),
        ),
        (
            "PersonalizedData",
            wire::dict([("ImageName", "DCP".into()), ("ImageType", "IsiBootEANFirmware".into())]),
        ),
    ] {
        state
            .serve(
                &session,
                &mut main,
                &wire::dict([("DataType", kind.into()), ("Arguments", args)]),
            )
            .unwrap();
    }
    let mut replies = mux_output(&output, 62078);
    assert_eq!(
        wire::get(&wire::receive(&mut replies).unwrap(), &["EANImageList"]).unwrap(),
        &Value::Array(vec![])
    );
    assert_eq!(
        wire::get(&wire::receive(&mut replies).unwrap(), &["ImageList"]).unwrap(),
        &Value::Array(vec!["DCP".into()])
    );
    let personalized = img4::personalize(&dcp, &ticket()).unwrap();
    let boot_object = wire::receive(&mut replies).unwrap();
    assert_eq!(data_field(&boot_object, &["FileData"]), personalized);
    assert!(boolean(&wire::receive(&mut replies).unwrap(), &["FileDataDone"]));
    let named = wire::receive(&mut replies).unwrap();
    assert_eq!(wire::string(&named, &["ImageName"]).unwrap(), "DCP");
    assert_eq!(data_field(&named, &["ImageData"]), personalized);
}

#[test]
fn untrusted_input_device_uses_img4_for_fud_and_personalized_boot_objects() {
    let bytes = im4p(b"ipdf");
    let file = fixture_files(None, false, &[("Firmware/InputDevice.im4p", &bytes)]);
    let mut state = restore_state(file.path());
    manifest_mut(&mut context_mut(&mut state).restore.identity).insert(
        "InputDevice".into(),
        wire::dict([
            ("Trusted", false.into()),
            ("Digest", Value::Data(Sha384::digest(&bytes).to_vec())),
            (
                "Info",
                wire::dict([
                    ("Path", "Firmware/InputDevice.im4p".into()),
                    ("Img4PayloadType", "ipdf".into()),
                    ("Personalize", true.into()),
                    ("IsFUDFirmware", true.into()),
                    ("RestoreRequestRules", Value::Array(vec![])),
                ]),
            ),
        ]),
    );
    // Preserve Trusted=false in signing metadata while wrapping the payload.
    assert_eq!(
        wire::get(
            &tss::request(&device_info(), &state.context.restore.identity).unwrap(),
            &["InputDevice", "Trusted"]
        )
        .unwrap()
        .as_boolean(),
        Some(false)
    );
    let (session, mut main, output) = mock_restored([]);
    for (kind, args) in [
        ("FUDData", Value::Dictionary(plist::Dictionary::new())),
        ("FUDData", wire::dict([("ImageName", "InputDevice".into())])),
        ("PersonalizedBootObjectV3", wire::dict([("ImageName", "InputDevice".into())])),
        ("SourceBootObjectV4", wire::dict([("ImageName", "InputDevice".into())])),
    ] {
        state
            .serve(
                &session,
                &mut main,
                &wire::dict([("DataType", kind.into()), ("Arguments", args)]),
            )
            .unwrap();
    }
    let assert_img4 = |data: &[u8]| {
        let (outer, rest) = img4::parse(data).unwrap();
        assert_eq!(outer.tag, 0x30);
        assert!(rest.is_empty());
        let (magic, fields) = img4::parse(outer.content).unwrap();
        assert_eq!(magic.content, b"IMG4");
        let (payload, fields) = img4::parse(fields).unwrap();
        assert_eq!(payload.encoded, bytes);
        let (manifest, rest) = img4::parse(fields).unwrap();
        assert_eq!(manifest.tag, 0xa0);
        assert_eq!(manifest.content, ticket());
        assert!(rest.is_empty());
    };
    let mut replies = mux_output(&output, 62078);
    let all = wire::receive(&mut replies).unwrap();
    assert_img4(data_field(&all, &["FUDImageData", "InputDevice"]));
    let one = wire::receive(&mut replies).unwrap();
    assert_eq!(wire::string(&one, &["ImageName"]).unwrap(), "InputDevice");
    assert_img4(data_field(&one, &["FUDImageData"]));
    let personalized = wire::receive(&mut replies).unwrap();
    assert_img4(data_field(&personalized, &["FileData"]));
    assert!(boolean(&wire::receive(&mut replies).unwrap(), &["FileDataDone"]));
    let source = wire::receive(&mut replies).unwrap();
    assert_eq!(data_field(&source, &["FileData"]), bytes);
    assert!(boolean(&wire::receive(&mut replies).unwrap(), &["FileDataDone"]));
}

#[test]
fn cpio_header_matches_odc_wire_format() {
    let mut bytes = vec![];
    restore::cpio_header(&mut bytes, "boot.efi", 0o100755, 123).unwrap();
    assert_eq!(&bytes[..6], b"070707");
    assert_eq!(&bytes[18..24], b"100755");
    assert_eq!(&bytes[59..65], b"000011");
    assert_eq!(&bytes[65..76], b"00000000173");
    assert_eq!(&bytes[76..], b"boot.efi\0");
}

#[test]
fn system_image_metadata_requests_use_manifest_components_and_exact_file_keys() {
    let root_hash = b"root hash from fixture";
    let metadata = b"canonical metadata from fixture";
    let file = fixture_compression(
        None,
        false,
        &[("root.hash", root_hash), ("canonical.meta", metadata)],
        zip::CompressionMethod::Stored,
    );
    let mut state = restore_state(file.path());
    for (component, path, bytes) in [
        ("SystemVolume", "root.hash", root_hash.as_slice()),
        ("Ap,SystemVolumeCanonicalMetadata", "canonical.meta", metadata.as_slice()),
    ] {
        manifest_mut(&mut context_mut(&mut state).restore.identity).insert(
            component.into(),
            wire::dict([
                ("Trusted", false.into()),
                ("Digest", Value::Data(Sha384::digest(bytes).to_vec())),
                (
                    "Info",
                    wire::dict([
                        ("Path", path.into()),
                        (
                            "Img4PayloadType",
                            if component == "SystemVolume" {
                                "isys"
                            } else {
                                "msys"
                            }
                            .into(),
                        ),
                    ]),
                ),
            ]),
        );
    }
    for (old, new) in [
        ("SystemVolume", "FutureSystemPayload"),
        ("Ap,SystemVolumeCanonicalMetadata", "FutureCanonicalPayload"),
    ] {
        let entries = manifest_mut(&mut context_mut(&mut state).restore.identity);
        let entry = entries.remove(old).unwrap();
        entries.insert(new.into(), entry);
    }
    let (session, mut main, output) = mock_restored([]);
    for kind in ["SystemImageRootHash", "SystemImageCanonicalMetadata"] {
        state
            .serve(&session, &mut main, &wire::dict([("DataType", kind.into())]))
            .unwrap();
    }
    let mut response = mux_output(&output, 62078);
    for (key, expected) in [
        ("SystemImageRootHashFile", root_hash.as_slice()),
        ("SystemImageCanonicalMetadataFile", metadata.as_slice()),
    ] {
        let message = wire::receive(&mut response).unwrap();
        assert_eq!(message.as_dictionary().unwrap().len(), 1);
        assert_eq!(wire::get(&message, &[key]).unwrap().as_data(), Some(expected));
    }
    assert_eq!(response.position(), response.get_ref().len() as u64);
}

#[test]
fn both_bootability_requests_stream_both_archive_versions_as_cpio() {
    let mut previous = None;
    for (bundle, kind) in ["BootabilityBundle", "BootabilityBundleV2"]
        .into_iter()
        .flat_map(|bundle| ["BootabilityBundle", "BootabilityBundleV2"].map(|kind| (bundle, kind)))
    {
        let image = format!("{bundle}/Restore/Bootability/test.bin");
        let trustcache = format!("{bundle}/Restore/Firmware/Bootability.dmg.trustcache");
        let directory = format!("{bundle}/Restore/Bootability/");
        let file = fixture_compression(
            None,
            false,
            &[
                (image.as_str(), b"bootability fixture"),
                (trustcache.as_str(), b"trustcache fixture"),
                (directory.as_str(), b""),
                ("BootabilityBundleV20/Restore/Bootability/ignored", b"ignored"),
            ],
            zip::CompressionMethod::Stored,
        );
        let mut state = restore_state(file.path());
        let (session, mut main, output) = mock_restored([]);
        state
            .serve(&session, &mut main, &wire::dict([("DataType", kind.into())]))
            .unwrap();
        let bytes = mux_output(&output, 62078).into_inner();
        let mut entries = std::collections::BTreeMap::new();
        let mut position = 0;
        loop {
            let header = &bytes[position..position + 76];
            assert_eq!(&header[..6], b"070707");
            let name_len =
                usize::from_str_radix(std::str::from_utf8(&header[59..65]).unwrap(), 8).unwrap();
            let size =
                usize::from_str_radix(std::str::from_utf8(&header[65..76]).unwrap(), 8).unwrap();
            position += 76;
            let name = std::str::from_utf8(&bytes[position..position + name_len - 1])
                .unwrap()
                .to_owned();
            assert_eq!(bytes[position + name_len - 1], 0);
            position += name_len;
            let data = bytes[position..position + size].to_vec();
            position += size;
            if name == "TRAILER!!!" {
                assert_eq!(size, 0);
                break;
            }
            assert!(entries.insert(name, data).is_none());
        }
        assert_eq!(position, bytes.len());
        assert_eq!(entries.len(), 2);
        assert_eq!(entries["test.bin"], b"bootability fixture");
        assert_eq!(entries["Bootability.trustcache"], b"trustcache fixture");
        if let Some(expected) = &previous {
            assert_eq!(&bytes, expected);
        }
        previous = Some(bytes);
    }
}

fn nor_fixture(
    names: &[&str],
    bytes: &[u8],
) -> (tempfile::NamedTempFile, restore::RestoreSession, plist::Dictionary) {
    let paths: Vec<_> = names.iter().map(|name| format!("Firmware/{name}")).collect();
    let files: Vec<_> = paths.iter().map(|path| (path.as_str(), bytes)).collect();
    let file = fixture_files(None, false, &files);
    let mut state = restore_state(file.path());
    let manifest = manifest_mut(&mut context_mut(&mut state).restore.identity);
    for (&name, path) in names.iter().zip(&paths) {
        let tag = match name {
            "LLB" => "illb",
            "iBoot" => "ibot",
            "RestoreSEP" => "rsep",
            "SEP" => "sepi",
            "SepStage1" => "stg1",
            _ => "test",
        };
        let mut entry = component_entry(path, bytes);
        let info = info_mut(&mut entry);
        info.insert("Img4PayloadType".into(), tag.into());
        info.insert("IsFirmwarePayload".into(), (!matches!(name, "SEP" | "SepStage1")).into());
        manifest.insert(name.into(), entry);
    }
    let signed = &state.context.restore;
    let expected = names
        .iter()
        .map(|&name| {
            let data = state.ipsw.personalized(&signed.identity, name, &signed.ticket).unwrap();
            (name, Value::Data(data))
        })
        .collect();
    (file, state, expected)
}

fn assert_nor_images(reply: &Value, expected: &plist::Dictionary) {
    for (key, name) in [
        ("LlbImageData", "LLB"),
        ("RestoreSEPImageData", "RestoreSEP"),
        ("SEPImageData", "SEP"),
    ] {
        assert_eq!(wire::get(reply, &[key]).unwrap(), &expected[name]);
    }
    assert_eq!(wire::optional(reply, &["SEPPatchImageData"]).unwrap(), expected.get("SepStage1"));
}

#[test]
fn nor_formats_preserve_firmware_order_and_separate_llb_and_sep_images() {
    let bytes = im4p(b"test");
    let (_file, mut state, expected) =
        nor_fixture(&["LLB", "Auxiliary", "iBoot", "RestoreSEP", "SEP", "SepStage1"], &bytes);
    let (session, mut main, output) = mock_restored([]);
    for named in [false, true] {
        let args = if named {
            wire::dict([("FlashVersion1", true.into())])
        } else {
            Value::Dictionary(plist::Dictionary::new())
        };
        state
            .serve(
                &session,
                &mut main,
                &wire::dict([("DataType", "NORData".into()), ("Arguments", args)]),
            )
            .unwrap();
    }
    let mut output = mux_output(&output, 62078);
    for named in [false, true] {
        let reply = wire::receive(&mut output).unwrap();
        assert_nor_images(&reply, &expected);
        let nor = wire::get(&reply, &["NorImageData"]).unwrap();
        if named {
            let nor = wire::dictionary(nor).unwrap();
            assert_eq!(nor.keys().map(String::as_str).collect::<Vec<_>>(), ["iBoot", "Auxiliary"]);
            assert_eq!(nor["iBoot"], expected["iBoot"]);
            assert_eq!(nor["Auxiliary"], expected["Auxiliary"]);
        } else {
            assert_eq!(
                nor.as_array().unwrap(),
                &[expected["iBoot"].clone(), expected["Auxiliary"].clone()]
            );
        }
    }
}

#[test]
fn large_nor_reply_crosses_mux_windows_and_allows_the_next_checkpoint() {
    let payload: Vec<u8> = (0..1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    let mut fields = img4::element(0x16, b"IM4P");
    fields.extend(img4::element(0x16, b"test"));
    fields.extend(img4::element(0x16, b"large NOR fixture"));
    fields.extend(img4::element(4, &payload));
    let bytes = img4::element(0x30, &fields);
    let (_file, mut state, expected) = nor_fixture(&["LLB", "iBoot", "RestoreSEP", "SEP"], &bytes);
    let (usb, peer_output, peer_input) = live_mux();
    let peer = std::thread::spawn(move || {
        let mut received = Vec::new();
        let mut sequence = 1u32;
        loop {
            let bytes = peer_input.recv_timeout(Duration::from_secs(5)).unwrap();
            if u32::from_be_bytes(bytes[..4].try_into().unwrap()) == 0 {
                peer_output.send(version_packet()).unwrap();
                continue;
            }
            let packet = mux::decode_packet(&bytes, 2).unwrap();
            if packet.protocol != 6 {
                continue;
            }
            let tcp_data = packet.payload;
            if tcp_data[13] == 2 {
                peer_output.send(syn_ack(62078, 1)).unwrap();
                continue;
            }
            if tcp_data.len() == 20 {
                continue;
            }
            assert_eq!(u32::from_be_bytes(tcp_data[4..8].try_into().unwrap()), sequence);
            sequence += (tcp_data.len() - 20) as u32;
            received.extend_from_slice(&tcp_data[20..]);
            peer_output.send(tcp(62078, 1, 1, sequence, 0x10, &[])).unwrap();
            if received.len() >= 4 {
                let length = u32::from_be_bytes(received[..4].try_into().unwrap()) as usize;
                if received.len() >= length + 4 {
                    assert_eq!(received.len(), length + 4);
                    assert!(length > 4 * 1024 * 1024);
                    let reply = wire::receive(&mut Cursor::new(received)).unwrap();
                    let mut checkpoint = Cursor::new(Vec::new());
                    wire::send(
                        &mut checkpoint,
                        &wire::dict([
                            ("MsgType", "CheckpointMsg".into()),
                            ("CHECKPOINT_NAME", "load_sep_os".into()),
                            ("CHECKPOINT_COMPLETE", true.into()),
                            ("CHECKPOINT_RESULT", 0u64.into()),
                        ]),
                    )
                    .unwrap();
                    peer_output
                        .send(tcp(62078, 1, 1, sequence, 0x10, checkpoint.get_ref()))
                        .unwrap();
                    // Keep the duplex endpoint alive for host ACKs until the
                    // host closes the channel after receiving the checkpoint.
                    while let Ok(bytes) = peer_input.recv_timeout(Duration::from_secs(5)) {
                        let packet = mux::decode_packet(&bytes, 2).unwrap();
                        if packet.protocol == 6 && packet.payload[13] & 4 != 0 {
                            break;
                        }
                    }
                    return reply;
                }
            }
        }
    });
    let session = Session::new(usb).unwrap();
    let mut main = session.connect(62078).unwrap();
    main.set_read_timeout(Duration::from_secs(5));
    state
        .serve(
            &session,
            &mut main,
            &wire::dict([
                ("DataType", "NORData".into()),
                ("Arguments", wire::dict([("FlashVersion1", "1".into())])),
            ]),
        )
        .unwrap();
    let checkpoint = wire::receive(&mut main).unwrap();
    assert_eq!(wire::string(&checkpoint, &["CHECKPOINT_NAME"]).unwrap(), "load_sep_os");
    assert!(boolean(&checkpoint, &["CHECKPOINT_COMPLETE"]));
    drop(main);
    drop(session);
    let reply = peer.join().unwrap();
    assert_nor_images(&reply, &expected);
    assert_eq!(wire::get(&reply, &["NorImageData", "iBoot"]).unwrap(), &expected["iBoot"]);
}

#[test]
fn cpio_names_must_be_nonempty_relative_archive_paths() {
    for name in ["", "../escape", "/absolute", "a/../b", "a\\b", "C:/boot", "nul\0name"] {
        let mut output = vec![];
        assert!(restore::cpio_header(&mut output, name, 0o100644, 0).is_err(), "{name:?}");
        assert!(output.is_empty());
    }
}

#[test]
fn bootability_rejects_colliding_or_reserved_names_before_streaming_any_bytes() {
    for reserved in [None, Some("TRAILER!!!"), Some("TRAILER!!!/")] {
        let mut files = vec![("BootabilityBundle/Restore/Bootability/file", b"first".as_slice())];
        let reserved_path;
        files.push(if let Some(name) = reserved {
            reserved_path = format!("BootabilityBundle/Restore/Bootability/{name}");
            (reserved_path.as_str(), b"hidden".as_slice())
        } else {
            ("BootabilityBundleV2/Restore/Bootability/file", b"second".as_slice())
        });
        let file = fixture_files(None, false, &files);
        let mut state = restore_state(file.path());
        let (session, mut main, output) = mock_restored([]);
        assert!(
            state
                .serve(&session, &mut main, &wire::dict([("DataType", "BootabilityBundle".into())]))
                .is_err()
        );
        assert!(mux_output(&output, 62078).into_inner().is_empty());
    }
}
