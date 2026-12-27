use super::*;
use zalivka::ipsw::Behavior;

#[path = "ipsw/manifests.rs"]
mod manifests_tests;
#[path = "ipsw/selection.rs"]
mod selection_tests;
#[path = "ipsw/verification.rs"]
mod verification_tests;

#[test]
fn stored_filesystem_crc_is_checked_before_restore_and_after_validation_seeks() {
    let file = fixture(None, false);
    let mut bytes = std::fs::read(file.path()).unwrap();
    let data_start = {
        let mut zip = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
        zip.by_name("Firmware/OS").unwrap().data_start().unwrap() as usize
    };
    bytes[data_start + 20] ^= 1;
    std::fs::write(file.path(), bytes).unwrap();
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert!(ipsw.prepare_filesystem(&identity()).is_err());
    assert!(ipsw.stream("Firmware/OS", &mut Vec::new()).is_err());
    let mut image = ipsw.image("Firmware/OS").unwrap();
    image.seek(SeekFrom::Start(10)).unwrap();
    image.read_exact(&mut [0; 4]).unwrap();
    image.seek(SeekFrom::Start(0)).unwrap();
    assert_eq!(
        image.read_to_end(&mut Vec::new()).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn deeply_nested_manifest_is_an_error_instead_of_a_process_abort() {
    let deep = format!("{}<string>x</string>{}", "<array>".repeat(4096), "</array>".repeat(4096));
    for body in [
        deep.clone(),
        format!(
            "<dict><key>BuildIdentities</key><array><dict><key>Manifest</key>\
                 <dict><key>Skipped</key>{deep}</dict></dict></array></dict>"
        ),
        format!(
            "<dict><key>BuildIdentities</key><array><dict><key>Info</key>\
                 <dict><key>Extra</key>{deep}</dict></dict></array></dict>"
        ),
    ] {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut zip = zip::ZipWriter::new(file.reopen().unwrap());
        zip.start_file(
            "BuildManifest.plist",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        write!(zip, "<plist>{body}</plist>").unwrap();
        zip.finish().unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_zalivka"))
            .arg("inspect")
            .arg(file.path())
            .arg("--json")
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{error}");
        assert!(error.contains("nested too deeply"), "{error}");
    }
}

#[test]
fn inspection_matches_the_full_manifest_for_xml_and_binary_and_checks_the_entire_stream() {
    let original = fixture(Some(recovery_identity()), false);
    let value = Ipsw::open(original.path()).unwrap().manifest;
    let mut binary = Vec::new();
    value.to_writer_binary(&mut binary).unwrap();
    let xml = wire::xml(&value).unwrap();
    let mut padded = xml.clone();
    padded.extend(std::iter::repeat_n(b' ', 512 * 1024));
    let mut invalid = padded.clone();
    invalid.extend_from_slice(b"<integer>7</integer>");
    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let archive = |bytes: &[u8]| {
            let file = tempfile::NamedTempFile::new().unwrap();
            let mut writer = zip::ZipWriter::new(file.reopen().unwrap());
            writer
                .start_file(
                    "BuildManifest.plist",
                    zip::write::SimpleFileOptions::default().compression_method(compression),
                )
                .unwrap();
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap();
            file
        };
        for bytes in [&xml, &padded, &binary] {
            let file = archive(bytes);
            let full = Ipsw::open(file.path()).unwrap();
            let (info, summaries) = Ipsw::inspect(file.path()).unwrap();
            let expected = full.identity_summaries().collect::<Result<Vec<_>>>().unwrap();
            assert_eq!(
                serde_json::to_value(summaries).unwrap(),
                serde_json::to_value(expected).unwrap()
            );
            assert_eq!(
                serde_json::to_value(&info).unwrap(),
                serde_json::to_value(full.firmware_info().unwrap()).unwrap()
            );
            assert_eq!(
                info.build_manifest_sha256,
                base16ct::lower::encode_string(&sha2::Sha256::digest(bytes))
            );
            assert!(full.reopen().is_ok());
        }
        let file = archive(&invalid);
        assert!(Ipsw::inspect(file.path()).is_err());
        assert!(Ipsw::open(file.path()).is_err());

        let file = archive(&padded);
        let mut bytes = std::fs::read(file.path()).unwrap();
        let central = test_support::zip_entry_offset(&bytes, "BuildManifest.plist");
        bytes[central + 16] ^= 1;
        std::fs::write(file.path(), bytes).unwrap();
        assert!(Ipsw::inspect(file.path()).is_err());
        assert!(Ipsw::open(file.path()).is_err());
    }
}

#[test]
fn large_build_manifests_are_accepted_up_to_the_metadata_limit() {
    let prefix = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
        <key>BuildIdentities</key><array><dict/></array>\
        <key>SupportedProductTypes</key><array><string>Mac</string></array>";
    let suffix = b"</dict></plist>";
    let padding = vec![b' '; 1024 * 1024];
    let limit = 256 * 1024 * 1024;
    for size in [36_513_770usize, limit, limit + 1] {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut zip = zip::ZipWriter::new(file.reopen().unwrap());
        zip.start_file(
            "BuildManifest.plist",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        zip.write_all(prefix).unwrap();
        let mut remaining = size - prefix.len() - suffix.len();
        while remaining > 0 {
            let n = remaining.min(padding.len());
            zip.write_all(&padding[..n]).unwrap();
            remaining -= n;
        }
        zip.write_all(suffix).unwrap();
        zip.finish().unwrap();
        let result = Ipsw::open(file.path());
        if size > limit {
            assert!(result.err().unwrap().to_string().contains("BuildManifest too large"));
        } else {
            assert!(result.is_ok(), "manifest of {size} bytes was rejected");
        }
    }
}

#[test]
fn ipsw_stream_preserves_stored_and_deflated_entries_across_block_boundaries() {
    let image: Vec<_> = (0..3 * 256 * 1024 + 123).map(|i| (i % 251) as u8).collect();
    let files = [
        ("empty", &image[..0]),
        ("small", &image[..17]),
        ("one-block", &image[..256 * 1024]),
        ("whole-blocks", &image[..2 * 256 * 1024]),
        ("partial-tail", image.as_slice()),
    ];
    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let file = fixture_compression(None, false, &files, compression);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        for (path, expected) in files {
            let mut output = Vec::new();
            assert_eq!(ipsw.stream(path, &mut output).unwrap(), expected.len() as u64);
            assert_eq!(output, expected, "{compression:?}: {path}");
        }
        assert_eq!(ipsw.read("Firmware/OS").unwrap(), im4p(b"test"));
    }
}

#[test]
fn deflated_entries_must_match_their_declared_length_even_if_the_crc_matches() {
    for size in [123, 512 * 1024] {
        let file = fixture_compression(
            None,
            false,
            &[("short.dmg", &vec![7; size])],
            zip::CompressionMethod::Deflated,
        );
        let mut bytes = std::fs::read(file.path()).unwrap();
        let central = test_support::zip_entry_offset(&bytes, "short.dmg");
        let local =
            u32::from_le_bytes(bytes[central + 42..central + 46].try_into().unwrap()) as usize;
        for declared in [size as u32 - 1, size as u32 + 1] {
            for offset in [central + 24, local + 22] {
                bytes[offset..offset + 4].copy_from_slice(&declared.to_le_bytes());
            }
            std::fs::write(file.path(), &bytes).unwrap();
            let mut ipsw = Ipsw::open(file.path()).unwrap();
            let mut written = Vec::new();
            assert!(ipsw.stream("short.dmg", &mut written).is_err());
            assert!(written.len() <= declared as usize);
            assert!(ipsw.read("short.dmg").is_err());
            assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
        }
    }
}

#[test]
fn opening_a_manifest_checks_the_zip_size_even_when_the_plist_and_crc_are_valid() {
    let file = fixture_compression(None, false, &[], zip::CompressionMethod::Deflated);
    let ipsw = Ipsw::open(file.path()).unwrap();
    let original = std::fs::read(file.path()).unwrap();
    let central = test_support::zip_entry_offset(&original, "BuildManifest.plist");
    let local =
        u32::from_le_bytes(original[central + 42..central + 46].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(original[central + 24..central + 28].try_into().unwrap());
    for wrong in [size - 1, size + 1] {
        let mut bytes = original.clone();
        for offset in [central + 24, local + 22] {
            bytes[offset..offset + 4].copy_from_slice(&wrong.to_le_bytes());
        }
        std::fs::write(file.path(), bytes).unwrap();
        assert!(ipsw.reopen().is_err());
        assert!(Ipsw::open(file.path()).is_err());
        assert!(Ipsw::inspect(file.path()).is_err());
    }
}

#[test]
fn independent_readers_reject_a_replaced_archive_even_with_the_same_manifest() {
    let first =
        fixture_compression(None, false, &[("extra", b"first")], zip::CompressionMethod::Stored);
    let second =
        fixture_compression(None, false, &[("extra", b"other")], zip::CompressionMethod::Stored);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("firmware.ipsw");
    std::fs::copy(first.path(), &path).unwrap();
    let mut ipsw = Ipsw::open(&path).unwrap();
    std::fs::rename(&path, dir.path().join("old.ipsw")).unwrap();
    std::fs::copy(second.path(), &path).unwrap();
    assert_eq!(Ipsw::open(&path).unwrap().manifest, ipsw.manifest);
    assert!(ipsw.image("extra").is_err());
    assert!(ipsw.reopen().is_err());
    assert_eq!(ipsw.read("extra").unwrap(), b"first");
}

#[test]
fn reopening_an_ipsw_rejects_a_replaced_build_manifest() {
    let file = fixture(None, false);
    let ipsw = Ipsw::open(file.path()).unwrap();
    assert_eq!(ipsw.reopen().unwrap().manifest, ipsw.manifest);
    let replacement = fixture(Some(recovery_identity()), false);
    std::fs::copy(replacement.path(), file.path()).unwrap();
    assert!(ipsw.reopen().err().unwrap().to_string().contains("BuildManifest changed"));
}

#[test]
fn worker_readers_share_the_verified_manifest_and_detect_changes_of_the_same_size() {
    for method in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let file = fixture_compression(None, false, &[], method);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        let worker = ipsw.reopen().unwrap();
        assert!(Arc::ptr_eq(&worker.manifest, &ipsw.manifest));
        drop(worker);
        let mut changed = (*ipsw.manifest).clone();
        changed.as_dictionary_mut().unwrap()["ProductVersion"] = "12.0".into();
        let replacement = test_support::ipsw(&changed, &[], method);
        std::fs::copy(replacement.path(), file.path()).unwrap();
        assert!(ipsw.reopen().err().unwrap().to_string().contains("BuildManifest changed"));

        ipsw = Ipsw::open(file.path()).unwrap();
        identities_mut(&mut ipsw).clear();
        assert!(ipsw.reopen().err().unwrap().to_string().contains("BuildManifest changed"));
    }
}

#[test]
fn empty_identity_lists_and_noncanonical_archive_paths_are_rejected() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut zip = zip::ZipWriter::new(file.reopen().unwrap());
    zip.start_file("BuildManifest.plist", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(
        &wire::xml(&wire::dict([
            ("BuildIdentities", Value::Array(vec![])),
            ("SupportedProductTypes", Value::Array(vec!["MacBookAir10,1".into()])),
        ]))
        .unwrap(),
    )
    .unwrap();
    zip.finish().unwrap();
    assert!(
        Ipsw::open(file.path())
            .err()
            .unwrap()
            .to_string()
            .contains("nonempty array")
    );
    for path in ["a//b", "a///", "//server/file"] {
        assert!(zalivka::ipsw::validate_path(path).is_err());
    }
}

#[test]
fn preflight_rejects_directory_components_and_empty_filesystems() {
    for (path, bytes) in
        [("Firmware/directory/", b"".as_slice()), ("Firmware/empty", b"".as_slice())]
    {
        let mut id = identity();
        manifest_mut(&mut id).insert("OS".into(), component_entry(path, bytes));
        let file = fixture_files(Some(id.clone()), false, &[(path, bytes)]);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        assert!(ipsw.validate_identity(&mut id).is_err());
    }
}

#[test]
fn recovery_variant_must_have_the_requested_restore_behavior() {
    let mut recovery = recovery_identity();
    info_mut(&mut recovery.value).insert("RestoreBehavior".into(), "Update".into());
    let file = fixture(Some(recovery), false);
    let ipsw = Ipsw::open(file.path()).unwrap();
    assert!(ipsw.recovery_identity(&device_info(), &identity()).is_err());
    let mut id = identity();
    info_mut(&mut id.value).insert("DeviceClass".into(), "".into());
    assert!(id.summary().is_err());
}

#[test]
fn metadata_variant_aliases_must_be_well_typed_and_consistent() {
    for alias in [true.into(), "DifferentCompanion".into()] {
        let mut id = identity();
        info_mut(&mut id.value).insert("RecoveryVariant".into(), alias);
        assert!(id.summary().is_err());
        assert!(id.is_macos().is_err());
    }
    let mut id = identity();
    info_mut(&mut id.value).insert("RecoveryVariant".into(), "macOS Customer".into());
    assert!(id.summary().is_ok());
    assert!(id.is_macos().unwrap());
    info_mut(&mut id.value).remove("MacOSVariant");
    let file = fixture(Some(id), false);
    let (_, ids) = Ipsw::inspect(file.path()).unwrap();
    assert_eq!(ids[1].macos_variant.as_deref(), Some("macOS Customer"));
}

#[test]
fn im4p_headers_resolve_boot_roles_and_stage_firmware_without_changing_the_manifest() {
    let mut id = identity();
    for name in ["iBSS", "iBEC", "RestoreRamDisk", "RestoreDeviceTree", "RestoreKernelCache"] {
        manifest_mut(&mut id).remove(name);
    }
    let mut files = Vec::new();
    for (name, tag, stage) in [
        ("OpaqueBootA", *b"ibss", None),
        ("OpaqueBootB", *b"ibec", None),
        ("OpaqueRamdisk", *b"rdsk", None),
        ("OpaqueTree", *b"rdtr", None),
        ("OpaqueKernel", *b"rkrn", None),
        ("OpaqueStageOne", *b"nx26", Some(true)),
        ("ANE", *b"anef", Some(false)),
    ] {
        let bytes = im4p(&tag);
        let path = format!("Firmware/opaque-{}", files.len());
        let mut entry = component_entry(&path, &bytes);
        let info = info_mut(&mut entry);
        info.remove("Img4PayloadType");
        if let Some(first) = stage {
            info.insert("IsLoadedByiBoot".into(), true.into());
            info.insert("IsLoadedByiBootStage1".into(), first.into());
        }
        manifest_mut(&mut id).insert(name.into(), entry);
        files.push((path, bytes));
    }
    let original = id.value.clone();
    let file_refs = files
        .iter()
        .map(|(path, data)| (path.as_str(), data.as_slice()))
        .collect::<Vec<_>>();
    let file = fixture_files(Some(id.clone()), false, &file_refs);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let stages = restore::preflight(&mut ipsw, &mut id).unwrap();
    assert_eq!(id.require_component_type(b"ibss").unwrap(), "OpaqueBootA");
    assert_eq!(id.payload_type("ANE").unwrap(), Some(*b"anef"));
    assert!(stages[0].contains(&restore::IBootStep::Component("OpaqueStageOne".into())));
    assert!(stages[1].contains(&restore::IBootStep::Component("ANE".into())));
    assert_eq!(id.value, original);
    assert_eq!(ipsw.identity(1).unwrap().value, original);
    assert_eq!(id.clone().payload_type("ANE").unwrap(), Some(*b"anef"));
    let signature = wire::dict([("ApImg4Ticket", Value::Data(ticket()))]);
    for (name, tag) in [("OpaqueBootA", *b"ibss"), ("ANE", *b"anef")] {
        let bytes = ipsw.personalized(&id, name, &signature).unwrap();
        assert_eq!(bytes, img4::personalize(&im4p(&tag), &ticket()).unwrap());
    }
    let request = tss::request(&device_info(), &id).unwrap();
    assert!(wire::get(&request, &["ANE"]).is_ok());
    assert_eq!(request, tss::request(&device_info(), &Identity::new(id.index, original)).unwrap());
    ipsw.verify_all_with_options(&Default::default()).unwrap();
}

#[test]
fn header_derived_nonce_slots_accept_dfu_defaults_and_validate_overrides() {
    for (tag, key) in [(*b"illb", "ApNonceSlotID"), (*b"sepi", "SepNonceSlotID")] {
        let bytes = im4p(&tag);
        let mut id = identity();
        let mut entry = component_entry("Firmware/opaque-slot", &bytes);
        info_mut(&mut entry).remove("Img4PayloadType");
        manifest_mut(&mut id).insert("OpaqueSlotComponent".into(), entry);
        info_mut(&mut id.value).insert("RequiresNonceSlot".into(), true.into());
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/opaque-slot", &bytes)]);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        ipsw.validate_identity(&mut id).unwrap();
        info_mut(&mut id.value).insert(key.into(), false.into());
        assert!(ipsw.validate_identity(&mut id).is_err());
        info_mut(&mut id.value).insert(key.into(), 3u64.into());
        ipsw.validate_identity(&mut id).unwrap();
    }
}

#[test]
fn header_types_do_not_override_explicit_manifest_types_on_shared_files() {
    let bytes = im4p(b"krnl");
    let mut retagged = bytes.clone();
    let offset = img4::type_offset(&retagged).unwrap();
    retagged[offset..offset + 4].copy_from_slice(b"nx26");
    let mut id = identity();
    let mut normal = component_entry("Firmware/shared-kernel", &bytes);
    info_mut(&mut normal).remove("Img4PayloadType");
    let restore = component_entry("Firmware/shared-kernel", &retagged);
    manifest_mut(&mut id).insert("OpaqueNormal".into(), normal);
    manifest_mut(&mut id).insert("OpaqueRetagged".into(), restore);
    let original = id.value.clone();
    let file = fixture_files(Some(id.clone()), false, &[("Firmware/shared-kernel", &bytes)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    ipsw.validate_identity(&mut id).unwrap();
    assert_eq!(id.payload_type("OpaqueNormal").unwrap(), Some(*b"krnl"));
    assert_eq!(id.payload_type("OpaqueRetagged").unwrap(), Some(*b"nx26"));
    let signature = wire::dict([("ApImg4Ticket", Value::Data(ticket()))]);
    assert_eq!(
        ipsw.personalized(&id, "OpaqueNormal", &signature).unwrap(),
        img4::personalize(&bytes, &ticket()).unwrap()
    );
    assert_eq!(
        ipsw.personalized(&id, "OpaqueRetagged", &signature).unwrap(),
        img4::personalize(&retagged, &ticket()).unwrap()
    );
    assert_eq!(id.value, original);
    ipsw.verify_all_with_options(&Default::default()).unwrap();
}

#[test]
fn absent_or_invalid_im4p_headers_cannot_supply_missing_firmware_types() {
    let invalid_tag = im4p(&[0xff, 0, 1, 2]);
    for bytes in [b"opaque binary".as_slice(), &im4p(b"anef")[..12], invalid_tag.as_slice()] {
        let mut id = identity();
        let mut entry = component_entry("Firmware/opaque", bytes);
        let info = info_mut(&mut entry);
        info.remove("Img4PayloadType");
        info.insert("IsLoadedByiBoot".into(), true.into());
        info.insert("IsLoadedByiBootStage1".into(), false.into());
        manifest_mut(&mut id).insert("OpaqueFirmware".into(), entry);
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/opaque", bytes)]);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        let error = restore::preflight(&mut ipsw, &mut id).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot resolve iBoot firmware payload type for OpaqueFirmware"),
            "{error:#}"
        );
        let signature = wire::dict([("ApImg4Ticket", Value::Data(ticket()))]);
        assert!(ipsw.personalized(&id, "OpaqueFirmware", &signature).is_err());
    }
}

#[test]
fn raw_trusted_files_do_not_require_an_img4_type_when_they_are_not_boot_objects() {
    let bytes = b"raw disk image";
    let mut id = identity();
    let mut entry = component_entry("raw.dmg", bytes);
    info_mut(&mut entry).remove("Img4PayloadType");
    manifest_mut(&mut id).insert("OS".into(), entry);
    let file = fixture_files(Some(id.clone()), false, &[("raw.dmg", bytes)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    restore::preflight(&mut ipsw, &mut id).unwrap();
    assert_eq!(id.payload_type("OS").unwrap(), None);
    assert_eq!(ipsw.component(&id, "OS").unwrap(), bytes);
    ipsw.verify_all_with_options(&Default::default()).unwrap();
}

#[test]
fn malformed_variant_metadata_is_not_treated_as_an_absent_variant() {
    for key in ["Variant", "RestoreBehavior", "MacOSVariant"] {
        for invalid in [Value::Boolean(false), "".into()] {
            let mut id = identity();
            info_mut(&mut id.value).insert(key.into(), invalid.clone());
            assert!(id.summary().is_err(), "{key}: {invalid:?}");
            if key == "MacOSVariant" {
                assert!(id.is_macos().is_err());
            }
            let file = fixture(Some(id), false);
            let ipsw = Ipsw::open(file.path()).unwrap();
            assert!(ipsw.select_behavior(&device_info(), Some(0), Behavior::Erase).is_err());
        }
    }
}

#[test]
fn preflight_rejects_malformed_optional_flags_and_partition_sizes() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    for key in [
        "RequiresUIDMode",
        "RequiresNonceSlot",
        "recoveryOSPartitionSize",
        "MinimumSystemPartition",
        "SystemPartitionPadding",
    ] {
        let mut id = identity();
        info_mut(&mut id.value).insert(key.into(), "invalid".into());
        assert!(restore::preflight(&mut ipsw, &mut id).is_err(), "{key}");
    }
    for key in [
        "Personalize",
        "IsLoadedByiBoot",
        "IsLoadedByiBootStage1",
        "IsFirmwarePayload",
        "IsSecondaryFirmwarePayload",
        "IsFUDFirmware",
        "IsEarlyAccessFirmware",
        "IsiBootEANFirmware",
        "IsiBootNonEssentialFirmware",
    ] {
        let mut id = identity();
        info_mut(&mut manifest_mut(&mut id)["iBSS"]).insert(key.into(), "false".into());
        assert!(restore::preflight(&mut ipsw, &mut id).is_err(), "{key}");
        assert!(ipsw.validate_identity(&mut id).is_err(), "{key}");
    }
}

#[test]
fn restore_preflight_resolves_ambiguous_optional_boot_roles_before_upload() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    for tag in ["rans", "rdcp", "ibdt", "rlgo", "rsep"] {
        let mut id = identity();
        for name in ["FutureA", "FutureB"] {
            manifest_mut(&mut id)
                .insert(name.into(), component_entry("Firmware/iBSS", &im4p(b"test")));
            declare_type(&mut id, name, tag);
        }
        let error = restore::preflight(&mut ipsw, &mut id).unwrap_err();
        assert!(error.to_string().contains("ambiguous Img4PayloadType"), "{tag}: {error:#}");
    }
}

#[test]
fn restore_preflight_reads_each_boot_component_once_across_roles_and_stages() {
    let mut id = identity();
    // A second name expects the same file with its own IMG4 tag.
    manifest_mut(&mut id)
        .insert("SharedFirmware".into(), component_entry("Firmware/iBSS", &im4p(b"nx26")));
    let sep = im4p(b"rsep");
    manifest_mut(&mut id).insert("RestoreSEP".into(), component_entry("Firmware/RestoreSEP", &sep));
    declare_type(&mut id, "RestoreSEP", "rsep");
    for (name, stage1) in
        [("iBSS", true), ("iBEC", false), ("RestoreSEP", false), ("SharedFirmware", true)]
    {
        let info = info_mut(&mut manifest_mut(&mut id)[name]);
        info.insert("IsLoadedByiBoot".into(), true.into());
        info.insert("IsLoadedByiBootStage1".into(), stage1.into());
    }
    let file = fixture_files(Some(id.clone()), false, &[("Firmware/RestoreSEP", &sep)]);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let output = reads.clone();
    let stages = zalivka::progress::Context::new(move |event| {
        if let zalivka::progress::Event::Log(record) = event
            && record.source == "ipsw:read"
            && !record.message.contains(':')
        {
            output.lock().unwrap().push(record.message);
        }
    })
    .run(|| restore::preflight(&mut ipsw, &mut id))
    .unwrap();
    for (stage, name) in [(0, "iBSS"), (1, "iBEC"), (1, "RestoreSEP"), (0, "SharedFirmware")] {
        assert!(stages[stage].contains(&restore::IBootStep::Component(name.into())));
    }
    let mut reads = reads.lock().unwrap();
    reads.sort();
    assert_eq!(
        *reads,
        [
            "Firmware/RestoreDeviceTree",
            "Firmware/RestoreKernelCache",
            "Firmware/RestoreRamDisk",
            "Firmware/RestoreSEP",
            "Firmware/iBEC",
            "Firmware/iBSS",
        ]
    );
    drop(reads);
    manifest_mut(&mut id)["SharedFirmware"]
        .as_dictionary_mut()
        .unwrap()
        .insert("Digest".into(), Value::Data(vec![0; 48]));
    let error = restore::preflight(&mut ipsw, &mut id).unwrap_err();
    assert!(error.to_string().contains("SharedFirmware"), "{error:#}");
}

#[test]
fn preflight_requires_exact_im4p_length_even_when_the_manifest_digest_matches() {
    for trailing in [true, false] {
        let mut bytes = im4p(b"ibec");
        if trailing {
            bytes.push(0);
        } else {
            bytes.pop();
        }
        let mut id = identity();
        manifest_mut(&mut id).insert("iBEC".into(), component_entry("Firmware/bad", &bytes));
        let file = fixture_compression(
            Some(id.clone()),
            false,
            &[("Firmware/bad", &bytes)],
            zip::CompressionMethod::Deflated,
        );
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        let error = restore::preflight(&mut ipsw, &mut id).unwrap_err();
        assert!(error.to_string().contains("not a complete IM4P"), "{error:#}");
    }
}

#[test]
fn restore_preflight_verifies_additional_stage_firmware_before_upload() {
    let bytes = im4p(b"nx26");
    for first in [false, true] {
        let mut id = identity();
        let mut entry = component_entry("Firmware/future", &bytes);
        let info = info_mut(&mut entry);
        info.insert("IsLoadedByiBoot".into(), true.into());
        info.insert("IsLoadedByiBootStage1".into(), first.into());
        manifest_mut(&mut id).insert("FutureStageFirmware".into(), entry);
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/future", &bytes)]);
        restore::preflight(&mut Ipsw::open(file.path()).unwrap(), &mut id).unwrap();

        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let file = fixture_files(Some(id.clone()), false, &[("Firmware/future", &corrupt)]);
        let error = restore::preflight(&mut Ipsw::open(file.path()).unwrap(), &mut id).unwrap_err();
        assert!(error.to_string().contains("FutureStageFirmware digest mismatch"), "{error:#}");
    }
}

#[test]
fn boot_components_require_a_digest_even_when_not_trusted() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    for trusted in [false, true] {
        for digest in [None, Some(Value::Data(vec![])), Some("invalid".into())] {
            let mut id = identity();
            let component = manifest_mut(&mut id)["iBEC"].as_dictionary_mut().unwrap();
            component.insert("Trusted".into(), trusted.into());
            component.remove("Digest");
            if let Some(digest) = digest {
                component.insert("Digest".into(), digest);
            }
            assert!(restore::preflight(&mut ipsw, &mut id).is_err());
            if trusted {
                assert!(ipsw.component(&id, "iBEC").is_err());
            }
        }
    }
}

#[test]
fn recovery_nonce_slot_metadata_is_checked_before_boot_by_declared_role() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    for (tag, slot) in [("illb", "ApNonceSlotID"), ("sepi", "SepNonceSlotID")] {
        let mut id = identity();
        manifest_mut(&mut id)
            .insert("FutureRole".into(), component_entry("Firmware/iBSS", &im4p(b"test")));
        declare_type(&mut id, "FutureRole", tag);
        info_mut(&mut id.value).insert("RequiresNonceSlot".into(), true.into());
        ipsw.validate_identity(&mut id).unwrap();
        info_mut(&mut id.value).insert(slot.into(), false.into());
        assert!(ipsw.validate_identity(&mut id).is_err());
        info_mut(&mut id.value).insert(slot.into(), 3u64.into());
        ipsw.validate_identity(&mut id).unwrap();
    }
}

#[test]
fn manifest_paths_are_checked_consistently_before_restore_and_full_verification() {
    for entry in [
        false.into(),
        wire::dict([("Info", false.into())]),
        wire::dict([("Info", wire::dict([("Path", false.into())]))]),
        wire::dict([("Info", wire::dict([("Path", "../OS".into())]))]),
        wire::dict([("Info", wire::dict([("Path", "Firmware/missing".into())]))]),
    ] {
        let mut id = identity();
        manifest_mut(&mut id).insert("Extra".into(), entry.clone());
        let file = fixture(Some(id.clone()), false);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        assert!(restore::preflight(&mut ipsw, &mut id).is_err(), "{entry:?}");
        assert!(ipsw.validate_identity(&mut id).is_err(), "{entry:?}");
        assert!(ipsw.verify_all_with_options(&Default::default()).is_err(), "{entry:?}");
    }
    for entry in [
        wire::dict([("Trusted", false.into())]),
        wire::dict([("Info", wire::dict([("IsFTAB", true.into())]))]),
    ] {
        let mut id = identity();
        manifest_mut(&mut id).insert("SigningMetadata".into(), entry);
        let file = fixture(Some(id.clone()), false);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        restore::preflight(&mut ipsw, &mut id).unwrap();
        ipsw.validate_identity(&mut id).unwrap();
        ipsw.verify_all_with_options(&Default::default()).unwrap();
    }
}

#[test]
fn oversized_components_are_rejected_from_zip_metadata_before_reading() {
    let file = fixture(None, false);
    let mut bytes = std::fs::read(file.path()).unwrap();
    let name = b"Firmware/iBSS";
    let offset = crate::test_support::zip_entry_offset(&bytes, std::str::from_utf8(name).unwrap());
    let size = (zalivka::ipsw::MAX_COMPONENT + 1) as u32;
    bytes[offset + 24..offset + 28].copy_from_slice(&size.to_le_bytes());
    std::fs::write(file.path(), bytes).unwrap();
    let error = Ipsw::open(file.path()).unwrap().read("Firmware/iBSS").unwrap_err();
    assert!(error.to_string().contains("exceeds memory limit"), "{error:#}");
}

#[test]
#[ignore = "streams a sparse 5 GiB ZIP64 archive; run explicitly in release mode"]
fn zip64_streams_five_gib_with_bounded_memory() {
    struct Sparse(std::fs::File);
    impl Write for Sparse {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if data.iter().all(|&b| b == 0) {
                self.0.seek(SeekFrom::Current(data.len() as i64))?;
                Ok(data.len())
            } else {
                self.0.write(data)
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }
    impl Seek for Sparse {
        fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
            self.0.seek(from)
        }
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut zip = zip::ZipWriter::new(Sparse(file.reopen().unwrap()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .large_file(true);
    let manifest = wire::dict([
        (
            "BuildIdentities",
            Value::Array(vec![wire::dict([("Manifest", wire::dict([] as [(&str, Value); 0]))])]),
        ),
        ("SupportedProductTypes", Value::Array(vec!["MacBookAir10,1".into()])),
    ]);
    zip.start_file("BuildManifest.plist", options).unwrap();
    zip.write_all(&wire::xml(&manifest).unwrap()).unwrap();
    zip.start_file("large.dmg", options).unwrap();
    let size = 5u64 * 1024 * 1024 * 1024 + 123;
    std::io::copy(&mut std::io::repeat(0).take(size), &mut zip).unwrap();
    zip.finish().unwrap();
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let mut image = ipsw.image("large.dmg").unwrap();
    assert_eq!(image.size(), size);
    image.seek(SeekFrom::Start(4 * 1024 * 1024 * 1024 + 99)).unwrap();
    let mut bytes = [1; 16];
    image.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [0; 16]);
    assert_eq!(ipsw.stream("large.dmg", &mut std::io::sink()).unwrap(), size);
    let report = ipsw.verify_all_with_options(&Default::default()).unwrap();
    assert_eq!(report.entries, 2);
    assert!(report.uncompressed_bytes > size);
}

fn identities_mut(ipsw: &mut Ipsw) -> &mut Vec<Value> {
    Arc::make_mut(&mut ipsw.manifest).as_dictionary_mut().unwrap()["BuildIdentities"]
        .as_array_mut()
        .unwrap()
}

#[test]
fn archive_paths_and_digest_mismatches_are_rejected() {
    for bad in ["../foo", "/absolute", "C:/Windows", "a\\b", "a/../b", "a/./b", ""] {
        assert!(zalivka::ipsw::validate_path(bad).is_err(), "{bad}");
    }
    assert!(zalivka::ipsw::verify_digest(b"data", &[0; 48]).is_err());
    assert!(zalivka::ipsw::verify_digest(b"data", &[0; 5]).is_err());
    assert!(zalivka::ipsw::verify_digest(b"data", &Sha384::digest(b"data")).is_ok());
}

#[test]
fn trusted_files_and_fileless_signing_metadata_use_the_same_digest_validation() {
    for (name, bad) in [
        (
            "OS",
            wire::dict([
                ("Trusted", true.into()),
                ("Info", wire::dict([("Path", "Firmware/OS".into())])),
            ]),
        ),
        ("Fileless", wire::dict([("Trusted", "true".into())])),
        ("Fileless", wire::dict([("Digest", "not data".into())])),
        ("Fileless", wire::dict([("Digest", Value::Data(vec![0; 7]))])),
    ] {
        let mut id = identity();
        manifest_mut(&mut id).insert(name.into(), bad);
        let file = fixture(Some(id.clone()), false);
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        assert!(restore::preflight(&mut ipsw, &mut id).is_err(), "{name}");
        assert!(ipsw.validate_identity(&mut id).is_err(), "{name}");
        assert!(ipsw.verify_all_with_options(&Default::default()).is_err(), "{name}");
    }
}

#[test]
fn direct_stored_images_reject_inconsistent_sizes_and_physical_truncation() {
    let file = fixture(None, false);
    let mut bytes = std::fs::read(file.path()).unwrap();
    let name = b"Firmware/OS";
    let offset = crate::test_support::zip_entry_offset(&bytes, std::str::from_utf8(name).unwrap());
    let original_size = u32::from_le_bytes(bytes[offset + 24..offset + 28].try_into().unwrap());
    bytes[offset + 24..offset + 28].copy_from_slice(&(original_size + 1).to_le_bytes());
    std::fs::write(file.path(), &bytes).unwrap();
    assert!(Ipsw::open(file.path()).unwrap().image("Firmware/OS").is_err());

    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let mut image = ipsw.image("Firmware/OS").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(file.path())
        .unwrap()
        .set_len(0)
        .unwrap();
    assert_eq!(image.read(&mut []).unwrap(), 0);
    assert_eq!(image.read(&mut [0]).unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
}
