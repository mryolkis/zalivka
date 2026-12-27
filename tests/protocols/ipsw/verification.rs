use super::*;

#[test]
fn full_ipsw_verification_checks_all_streams_and_manifest_digests() {
    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let file =
            fixture_compression(None, false, &[("extra", b"unreferenced data")], compression);
        let report = Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default())
            .unwrap();
        assert_eq!(report.entries, 8);
        assert_eq!(report.manifest_digests, 6);
        assert!(report.uncompressed_bytes > 6 * im4p(b"test").len() as u64);
    }
    let mut bad = identity();
    manifest_mut(&mut bad)
        .get_mut("OS")
        .unwrap()
        .as_dictionary_mut()
        .unwrap()
        .insert("Digest".into(), Value::Data(vec![1; 48]));
    let file = fixture(Some(bad), false);
    assert!(
        Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default())
            .unwrap_err()
            .to_string()
            .contains("digest mismatch")
    );
    let file = fixture_files(None, false, &[("extra", b"unreferenced unique bytes")]);
    let mut bytes = std::fs::read(file.path()).unwrap();
    let offset = bytes.windows(25).position(|w| w == b"unreferenced unique bytes").unwrap();
    bytes[offset] ^= 0xff;
    std::fs::write(file.path(), bytes).unwrap();
    assert!(
        Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default())
            .is_err()
    );

    let mut truncated_ftab = vec![0; 48];
    truncated_ftab[36..40].copy_from_slice(b"ftab");
    truncated_ftab[40..44].copy_from_slice(&1u32.to_le_bytes());
    let file = fixture_files(None, false, &[("unreferenced.ftab", &truncated_ftab)]);
    assert!(
        Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default())
            .is_err()
    );
}

#[test]
fn verification_scans_the_file_that_passed_the_archive_checksum() {
    let original = fixture(None, false);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("firmware.ipsw");
    let moved = dir.path().join("checked.ipsw");
    std::fs::copy(original.path(), &path).unwrap();
    let checksum =
        base16ct::lower::encode_string(&sha2::Sha256::digest(std::fs::read(&path).unwrap()));
    let swap = path.clone();
    let context = zalivka::progress::Context::new(move |event| {
        if let zalivka::progress::Event::Transfer(update) = event
            && update.stage == "IPSW verification"
            && update.finished
        {
            std::fs::rename(&swap, &moved).unwrap();
            std::fs::write(&swap, b"different archive").unwrap();
        }
    });
    let report = context
        .run(|| {
            zalivka::operations::verify_with_options(&path, Some(&checksum), &Default::default())
        })
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"different archive");
    assert!(report.archive_checksum_verified);
    assert_eq!(report.manifest_digests, FIXTURE_COMPONENTS.len());
}

#[test]
fn encrypted_aea_digests_are_explicitly_deferred_and_archive_hash_can_be_checked() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/aea-verification.json")).unwrap();
    use base64::Engine;
    let encrypted = base64::engine::general_purpose::STANDARD
        .decode(vectors["vectors"][0]["archive"].as_str().unwrap())
        .unwrap();
    let mut id = identity();
    manifest_mut(&mut id)
        .insert("BaseSystem".into(), component_entry("image.dmg.aea", b"decrypted content"));
    let file = fixture_files(Some(id), false, &[("image.dmg.aea", &encrypted)]);
    let report = Ipsw::open(file.path())
        .unwrap()
        .verify_all_with_options(&Default::default())
        .unwrap();
    assert_eq!(report.aea_content_digests_not_checked, ["image.dmg.aea"]);
    assert!(!report.archive_checksum_verified);
    assert!(report.archive_checksum.is_none());
    let checksum =
        base16ct::lower::encode_string(&sha2::Sha256::digest(std::fs::read(file.path()).unwrap()));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("verify")
        .arg(file.path())
        .args(["--checksum", &checksum.to_uppercase()])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["archive_checksum_verified"], true);
    assert_eq!(value["archive_checksum"], checksum);
    assert_eq!(value["firmware"]["version"], "11.0");
    assert_eq!(value["firmware"]["build"], "20A2411");
    assert_eq!(value["firmware"]["products"][0], "MacBookAir10,1");
    assert_eq!(value["aea_content_digests_not_checked"][0], "image.dmg.aea");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
        .arg("verify")
        .arg(file.path())
        .args(["--checksum", &"00".repeat(32)])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn restore_digest_hashes_the_retagged_im4p_and_preserves_the_original_file() {
    let raw = im4p(b"krnl");
    let mut restore = raw.clone();
    let offset = img4::type_offset(&raw).unwrap();
    restore[offset..offset + 4].copy_from_slice(b"rkrn");
    let mut id = identity();
    let entries = manifest_mut(&mut id);
    entries.insert("RestoreKernelCache".into(), component_entry("Firmware/real-kernel", &restore));
    entries.insert("KernelCache".into(), component_entry("Firmware/real-kernel", &raw));
    let file = fixture_files(Some(id.clone()), false, &[("Firmware/real-kernel", &raw)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert_eq!(ipsw.component(&id, "RestoreKernelCache").unwrap(), raw);
    assert_eq!(ipsw.component(&id, "KernelCache").unwrap(), raw);
    ipsw.verify_all_with_options(&Default::default()).unwrap();
    let personalized = img4::personalize_with_metadata(
        "RestoreKernelCache",
        &raw,
        &wire::dict([("ApImg4Ticket", Value::Data(ticket()))]),
        &id.value,
    )
    .unwrap();
    assert!(personalized.windows(restore.len()).any(|w| w == restore));
    assert_eq!(img4::type_offset(&raw[..4]), None);
    let mut corrupt = raw;
    *corrupt.last_mut().unwrap() ^= 1;
    let file = fixture_files(Some(id.clone()), false, &[("Firmware/real-kernel", &corrupt)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert!(ipsw.component(&id, "RestoreKernelCache").is_err());
    assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
}

#[test]
fn manifest_payload_types_drive_verification_and_personalization_for_new_component_names() {
    let raw = im4p(b"krnl");
    let offset = img4::type_offset(&raw).unwrap();
    for component in ["RestoreKernelCache", "Ap,FutureRestoreEngine"] {
        let mut expected = raw.clone();
        expected[offset..offset + 4].copy_from_slice(b"nx26");
        let mut entry = component_entry("Firmware/new-engine", &expected);
        info_mut(&mut entry).insert("Img4PayloadType".into(), "nx26".into());
        let mut id = identity();
        if component == "RestoreKernelCache" {
            let boot = manifest_mut(&mut id)["RestoreKernelCache"].clone();
            manifest_mut(&mut id).insert("DeclaredBootKernel".into(), boot);
        }
        manifest_mut(&mut id).insert(component.into(), entry);
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/new-engine", &raw)]);
        let original_archive = std::fs::read(file.path()).unwrap();
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        restore::preflight(&mut ipsw, &mut id).unwrap();
        assert_eq!(ipsw.component(&id, component).unwrap(), raw);
        ipsw.verify_all_with_options(&Default::default()).unwrap();
        let tss = wire::dict([("ApImg4Ticket", Value::Data(ticket()))]);
        let personalized = ipsw.personalized(&id, component, &tss).unwrap();
        let (image, _) = img4::parse(&personalized).unwrap();
        let (_, body) = img4::parse(image.content).unwrap();
        let (payload, _) = img4::parse(body).unwrap();
        assert_eq!(payload.encoded, expected);
        assert_eq!(std::fs::read(file.path()).unwrap(), original_archive);

        let mut corrupt = raw.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/new-engine", &corrupt)]);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        assert!(ipsw.component(&id, component).is_err());
        assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
        assert!(ipsw.personalized(&id, component, &tss).is_err());
    }
}

#[test]
fn shared_files_keep_distinct_manifest_payload_types_for_unknown_components() {
    let raw = im4p(b"orig");
    let offset = img4::type_offset(&raw).unwrap();
    let mut id = identity();
    for (name, tag) in [("FutureA", "nxa1"), ("FutureB", "nxb2")] {
        let mut bytes = raw.clone();
        bytes[offset..offset + 4].copy_from_slice(tag.as_bytes());
        let mut entry = component_entry("Firmware/shared-future", &bytes);
        info_mut(&mut entry).insert("Img4PayloadType".into(), tag.into());
        manifest_mut(&mut id).insert(name.into(), entry);
    }
    let file = fixture_files(Some(id.clone()), false, &[("Firmware/shared-future", &raw)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    ipsw.verify_all_with_options(&Default::default()).unwrap();
    for name in ["FutureA", "FutureB"] {
        assert_eq!(ipsw.component(&id, name).unwrap(), raw);
    }
    // A component cannot borrow the retagged digest input of another component
    // even when both refer to the same ZIP entry.
    info_mut(&mut manifest_mut(&mut id)["FutureB"]).insert("Img4PayloadType".into(), "nxa1".into());
    let file = fixture_files(Some(id.clone()), false, &[("Firmware/shared-future", &raw)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert!(ipsw.component(&id, "FutureA").is_ok());
    assert!(ipsw.component(&id, "FutureB").is_err());
    assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
}

#[test]
fn malformed_manifest_payload_types_fail_before_restore_instead_of_using_legacy_tags() {
    for invalid in [Value::Boolean(true), "".into(), "abc".into(), "abcde".into(), "éxy".into()] {
        let mut id = identity();
        info_mut(&mut manifest_mut(&mut id)["RestoreKernelCache"])
            .insert("Img4PayloadType".into(), invalid);
        let file = fixture(Some(id.clone()), false);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        let tss = wire::dict([("ApImg4Ticket", Value::Data(ticket()))]);
        for error in [
            restore::preflight(&mut ipsw, &mut id).unwrap_err(),
            ipsw.validate_identity(&mut id).unwrap_err(),
            ipsw.component(&id, "RestoreKernelCache").unwrap_err(),
            ipsw.personalized(&id, "RestoreKernelCache", &tss).unwrap_err(),
            ipsw.verify_all_with_options(&Default::default()).err().unwrap(),
            img4::personalize_with_metadata("RestoreKernelCache", &im4p(b"krnl"), &tss, &id.value)
                .unwrap_err(),
        ] {
            assert!(
                format!("{error:#}").contains("RestoreKernelCache Info.Img4PayloadType"),
                "{error:#}"
            );
        }
    }
}

#[test]
fn shared_files_keep_each_components_digest_algorithm_and_restore_tag() {
    let raw = im4p(b"krnl");
    let mut restored = raw.clone();
    let offset = img4::type_offset(&raw).unwrap();
    restored[offset..offset + 4].copy_from_slice(b"rkrn");
    for kernel_digest in
        [sha2::Sha256::digest(&restored).to_vec(), Sha384::digest(&restored).to_vec()]
    {
        let mut id = identity();
        for (name, digest) in [
            ("RestoreKernelCache", kernel_digest),
            // This digest describes rkrn, although this component requires rdtr.
            ("RestoreDeviceTree", Sha384::digest(&restored).to_vec()),
        ] {
            manifest_mut(&mut id).insert(
                name.into(),
                wire::dict([
                    ("Digest", Value::Data(digest)),
                    (
                        "Info",
                        wire::dict([
                            ("Path", "Firmware/shared".into()),
                            (
                                "Img4PayloadType",
                                if name == "RestoreKernelCache" {
                                    "rkrn"
                                } else {
                                    "rdtr"
                                }
                                .into(),
                            ),
                        ]),
                    ),
                ]),
            );
        }
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/shared", &raw)]);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        assert_eq!(ipsw.component(&id, "RestoreKernelCache").unwrap(), raw);
        assert!(ipsw.component(&id, "RestoreDeviceTree").is_err());
        assert!(ipsw.verify_all_with_options(&Default::default()).is_err());

        let mut tree = raw.clone();
        tree[offset..offset + 4].copy_from_slice(b"rdtr");
        manifest_mut(&mut id)["RestoreDeviceTree"]
            .as_dictionary_mut()
            .unwrap()
            .insert("Digest".into(), Value::Data(Sha384::digest(&tree).to_vec()));
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/shared", &raw)]);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        assert_eq!(ipsw.component(&id, "RestoreDeviceTree").unwrap(), raw);
        ipsw.verify_all_with_options(&Default::default()).unwrap();
    }
}

#[test]
fn shared_bundles_match_each_authenticated_digest_and_reject_metadata_only_digests() {
    let first = b"firmware payload";
    let second = b"configuration";
    let first_digest = sha1::Sha1::digest(first).to_vec();
    let second_digest = sha2::Sha256::digest(second).to_vec();
    let bundle = Value::Array(vec![
        wire::dict([
            ("Payload", Value::Data(first.to_vec())),
            ("Digest", Value::Data(first_digest.clone())),
        ]),
        wire::dict([
            ("Payload", Value::Data(second.to_vec())),
            ("Digest", Value::Data(second_digest.clone())),
        ]),
        wire::dict([("Digest", Value::Data(vec![0; 32]))]),
    ]);
    for binary in [false, true] {
        let mut bytes = Vec::new();
        if binary {
            bundle.to_writer_binary(&mut bytes).unwrap();
        } else {
            bytes = wire::xml(&bundle).unwrap();
        }
        for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
            let mut id = identity();
            for (name, digest) in [
                ("BundleFirmware", first_digest.clone()),
                ("BundleConfiguration", second_digest.clone()),
                ("WholeBundle", Sha384::digest(&bytes).to_vec()),
            ] {
                let mut entry = component_entry("shared.plist", &bytes);
                entry
                    .as_dictionary_mut()
                    .unwrap()
                    .insert("Digest".into(), Value::Data(digest));
                manifest_mut(&mut id).insert(name.into(), entry);
            }
            let files = [("shared.plist", bytes.as_slice())];
            let file = fixture_compression(Some(id.clone()), false, &files, compression);
            let mut ipsw = Ipsw::open(file.path()).unwrap();
            for name in ["BundleFirmware", "BundleConfiguration", "WholeBundle"] {
                assert_eq!(ipsw.component(&id, name).unwrap(), bytes);
            }
            assert_eq!(
                ipsw.verify_all_with_options(&Default::default()).unwrap().manifest_digests,
                9
            );

            let mut invalid = component_entry("shared.plist", &bytes);
            invalid
                .as_dictionary_mut()
                .unwrap()
                .insert("Digest".into(), Value::Data(vec![0; 32]));
            manifest_mut(&mut id).insert("MetadataOnly".into(), invalid);
            let file = fixture_compression(Some(id.clone()), false, &files, compression);
            let mut ipsw = Ipsw::open(file.path()).unwrap();
            assert!(ipsw.component(&id, "MetadataOnly").is_err());
            assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
        }
    }
}

#[test]
fn empty_components_have_the_same_digest_in_memory_and_streaming() {
    let mut id = identity();
    manifest_mut(&mut id).insert("Empty".into(), component_entry("empty", b""));
    let file = fixture_files(Some(id.clone()), false, &[("empty", b"")]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert!(ipsw.component(&id, "Empty").unwrap().is_empty());
    assert_eq!(ipsw.verify_all_with_options(&Default::default()).unwrap().manifest_digests, 7);
}

#[test]
fn buffered_stored_and_single_payload_containers_verify_without_temporary_storage() {
    let payload = b"inner payload";
    let inner = test_support::ftab(b"rkos", &[(*b"rkos", payload, 0)]);
    let large = vec![0x35; 2 * 1024 * 1024 + 17];
    let mut flat = test_support::uarp(3, 84, &large);
    flat.extend_from_slice(b"trailing metadata outside the payload");
    for (compression, uarp, data) in [
        (zip::CompressionMethod::Deflated, test_support::uarp(3, 84, &inner), payload.as_slice()),
        (
            zip::CompressionMethod::Stored,
            test_support::uarp(3, 2 * 1024 * 1024 + 84, &inner),
            payload,
        ),
        (zip::CompressionMethod::Deflated, flat, large.as_slice()),
    ] {
        for corrupt in [false, true] {
            let mut id = identity();
            let expected: &[u8] = if corrupt { b"wrong" } else { data };
            manifest_mut(&mut id).insert(
                "USBPortController1,USBFirmware".into(),
                component_entry("Firmware/inner.uarp", expected),
            );
            let file = fixture_compression(
                Some(id),
                false,
                &[("Firmware/inner.uarp", &uarp)],
                compression,
            );
            // A regular file cannot hold temporary files. Only change the child environment.
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
                .env("TMPDIR", file.path())
                .env("TEMP", file.path())
                .env("TMP", file.path())
                .arg("verify")
                .arg(file.path())
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.success(), !corrupt, "{compression:?}: {error}");
            if corrupt {
                assert!(error.contains("manifest digest mismatch"), "{error}");
            }
        }
    }
}

#[test]
fn ftab_and_uarp_manifest_digests_validate_inner_payloads_across_stream_chunks() {
    use zalivka::firmware::payload_ranges;
    let payload = vec![0x35; 3 * 1024 * 1024 + 17];
    let ftab = test_support::ftab(b"rkos", &[(*b"rkos", &payload, 0)]);
    let mut uarp = test_support::uarp(2, 84, &payload);
    uarp[48..52].copy_from_slice(b"DL01");
    let mut id = identity();
    let entries = manifest_mut(&mut id);
    entries.insert("Timer,RTKitOS,1".into(), component_entry("Firmware/inner.ftab", &payload));
    entries.insert(
        "USBPortController1,USBFirmware".into(),
        component_entry("Firmware/inner.uarp", &payload),
    );
    let file = fixture_files(
        Some(id.clone()),
        false,
        &[("Firmware/inner.ftab", &ftab), ("Firmware/inner.uarp", &uarp)],
    );
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert_eq!(ipsw.component(&id, "Timer,RTKitOS,1").unwrap(), ftab);
    assert_eq!(ipsw.component(&id, "USBPortController1,USBFirmware").unwrap(), uarp);
    ipsw.verify_all_with_options(&Default::default()).unwrap();
    uarp[76..80].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(payload_ranges(&uarp, uarp.len() as u64).is_err());
    let mut bad = ftab;
    bad[52..56].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(payload_ranges(&bad, bad.len() as u64).is_err());
}

#[test]
fn secure_element_checks_each_upld_before_reporting_or_completing_a_transfer() {
    const KEY: &str = "SE,UpdatePayload";
    let update = |version: &[u8], size| {
        let upld = img4::element(
            0x30,
            &[img4::element(0x16, b"UPLD"), img4::element(0x30, &img4::element(4, version))]
                .concat(),
        );
        let record = img4::element(
            0x30,
            &[
                img4::element(2, &[0]),
                img4::element(4, &[4; 32]),
                img4::element(0x16, version),
                upld.clone(),
                img4::element(0x30, &img4::element(4, &vec![0; size])),
            ]
            .concat(),
        );
        (record, Value::Data(sha2::Sha256::digest(upld).to_vec()))
    };
    let (dev, dev_hash) = update(b"development", 100);
    let (prod, prod_hash) = update(b"production", 3 * 1024 * 1024);
    let archive = |first: &[u8], second: &[u8]| {
        img4::element(
            0x30,
            &[img4::element(2, &[1]), img4::element(0x30, &[first, second].concat())].concat(),
        )
    };
    let bytes = archive(&dev, &prod);
    let mut id = identity();
    manifest_mut(&mut id).insert(
        KEY.into(),
        wire::dict([
            ("Info", wire::dict([("Path", "update.sefw".into())])),
            ("DevelopmentUpdatePayloadHash", dev_hash),
            ("ProductionUpdatePayloadHash", prod_hash),
        ]),
    );
    let file = fixture_compression(
        Some(id.clone()),
        false,
        &[("update.sefw", &bytes)],
        zip::CompressionMethod::Deflated,
    );
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let report = ipsw.verify_all_with_options(&Default::default()).unwrap();
    let component = report.components.iter().find(|c| c.component == KEY).unwrap();
    assert!(component.digest_verified && component.skipped_reason.is_none());
    assert_eq!(component.algorithm, Some("sha256"));
    assert_eq!(
        component.update_payload_hashes,
        ["DevelopmentUpdatePayloadHash", "ProductionUpdatePayloadHash"]
    );
    let file = report.files.iter().find(|f| f.path == "update.sefw").unwrap();
    assert_eq!(file.manifest_digests, 2);
    assert!(!file.incomplete());
    assert_eq!(ipsw.component(&id, KEY).unwrap(), bytes);

    // A long development payload moves the production UPLD past the first
    // block. The fallback must check both records and reject trailing bytes.
    let (long_dev, _) = update(b"development", 2 * 1024 * 1024);
    let mut late = archive(&long_dev, &prod);
    for trailing in [false, true] {
        if trailing {
            late.push(0);
        }
        let file = fixture_files(Some(id.clone()), false, &[("update.sefw", &late)]);
        let mut archive = Ipsw::open(file.path()).unwrap();
        assert_eq!(archive.verify_all_with_options(&Default::default()).is_err(), trailing);
        assert_eq!(archive.component(&id, KEY).is_err(), trailing);
    }

    for invalid in [Value::Data(vec![0; 31]), true.into()] {
        let mut bad = id.clone();
        manifest_mut(&mut bad)[KEY]
            .as_dictionary_mut()
            .unwrap()
            .insert("DevelopmentUpdatePayloadHash".into(), invalid);
        let err = ipsw.validate_identity(&mut bad).unwrap_err();
        assert!(format!("{err:#}").contains("DevelopmentUpdatePayloadHash"));
    }

    let mut wrong = id.clone();
    manifest_mut(&mut wrong)[KEY]
        .as_dictionary_mut()
        .unwrap()
        .insert("ProductionUpdatePayloadHash".into(), Value::Data(vec![3; 32]));
    identities_mut(&mut ipsw).push(wrong.value.clone());
    assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
    for (id, data) in
        [(wrong, bytes), (id.clone(), archive(&prod, &dev)), (id, archive(&dev, &dev))]
    {
        let file = fixture_files(Some(id.clone()), false, &[("update.sefw", &data)]);
        let mut state = restore_state(file.path());
        assert!(state.ipsw.verify_all_with_options(&Default::default()).is_err());
        assert!(state.ipsw.component(&id, KEY).is_err());
        context_mut(&mut state).restore.identity = id;
        let mut handshake = syn_ack(62078, 1);
        handshake[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
        let (usb, output) = mock_mux(vec![version_packet(), handshake]);
        let session = Session::new(usb).unwrap();
        let mut main = session.connect(62078).unwrap();
        let request = wire::dict([
            ("DataType", "SourceBootObjectV4".into()),
            ("Arguments", wire::dict([("ImageName", KEY.into())])),
        ]);
        let error = state.serve(&session, &mut main, &request).unwrap_err();
        assert!(format!("{error:#}").contains("UpdatePayloadHash"), "{error:#}");
        let sent = mux_output(&output, 62078).into_inner();
        assert!(!sent.windows(12).any(|s| s == b"FileDataDone"));
    }
}

#[test]
fn verification_reports_crc_only_files_and_each_identity_component() {
    let mut id = identity();
    manifest_mut(&mut id).insert(
        "NoDigest".into(),
        wire::dict([("Info", wire::dict([("Path", "unsigned.bin".into())]))]),
    );
    let file = fixture_files(
        Some(id),
        false,
        &[("unsigned.bin", b"unsigned"), ("unreferenced.bin", b"extra")],
    );
    let report = Ipsw::open(file.path())
        .unwrap()
        .verify_all_with_options(&Default::default())
        .unwrap();
    assert!(!report.apple_signature_verified);
    let unsigned = report.files.iter().find(|file| file.path == "unsigned.bin").unwrap();
    assert!(unsigned.crc_only && unsigned.skipped_checks[0].contains("no digest"));
    let unreferenced = report.files.iter().find(|file| file.path == "unreferenced.bin").unwrap();
    assert!(unreferenced.crc_only && unreferenced.skipped_checks[0].contains("not referenced"));
    let missing = report
        .components
        .iter()
        .find(|component| component.component == "NoDigest")
        .unwrap();
    assert_eq!(missing.identity_index, 1);
    assert!(!missing.digest_verified);
    assert!(missing.algorithm.is_none());
    assert_eq!(
        report
            .components
            .iter()
            .filter(|component| component.digest_verified)
            .count(),
        12
    );
}

#[test]
fn full_verification_checks_aea_plaintext_and_the_cli_accepts_explicit_keys() {
    use base64::Engine;
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/aea-verification.json")).unwrap();
    let decode = |value: &serde_json::Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().unwrap())
            .unwrap()
    };
    let plaintext = decode(&vectors["plaintext"]);
    let encrypted = decode(&vectors["vectors"][1]["archive"]);
    let mut id = identity();
    manifest_mut(&mut id).insert("BaseSystem".into(), component_entry("image.dmg.aea", &plaintext));
    for method in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let file =
            fixture_compression(Some(id.clone()), false, &[("image.dmg.aea", &encrypted)], method);
        let options = zalivka::aea::Options {
            key: Some(
                base16ct::mixed::decode_vec(vectors["key"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            ..Default::default()
        };
        let report = Ipsw::open(file.path()).unwrap().verify_all_with_options(&options).unwrap();
        assert!(report.aea_content_digests_not_checked.is_empty());
        let aea = report.files.iter().find(|file| file.path == "image.dmg.aea").unwrap();
        assert!(aea.aea.as_ref().unwrap().integrity_verified);
        assert!(aea.aea.as_ref().unwrap().content_verified);
        assert!(!aea.crc_only);
        assert!(
            report
                .components
                .iter()
                .find(|entry| entry.component == "BaseSystem")
                .unwrap()
                .digest_verified
        );
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
            .arg("verify")
            .arg(file.path())
            .args(["--aea-key", vectors["key"].as_str().unwrap()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(json["aea_content_digests_not_checked"].as_array().unwrap().is_empty());
        let mut wrong = id.clone();
        manifest_mut(&mut wrong)
            .get_mut("BaseSystem")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert("Digest".into(), Value::Data(vec![1; 48]));
        let file =
            fixture_compression(Some(wrong), false, &[("image.dmg.aea", &encrypted)], method);
        assert!(Ipsw::open(file.path()).unwrap().verify_all_with_options(&options).is_err());
    }
}
