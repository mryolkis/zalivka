use super::*;

fn embedded_ticket(chip: u64, board: u64, measurements: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut objects = hardware_properties(chip, board, 1);
    for &(tag, digest) in measurements {
        let field = measurement_property(b"DGST", &img4::element(4, digest));
        objects.extend(measurement_property(tag, &img4::element(0x31, &field)));
    }
    tss::ticket(&measurement_ticket(&objects)).unwrap().to_vec()
}

fn ticket_fixture(
    identity: Identity,
    measurements: &[(&[u8; 4], &[u8])],
) -> tempfile::NamedTempFile {
    let ticket = embedded_ticket(0x8103, 0x0a, measurements);
    let path = "Firmware/Manifests/restore/macOS Customer/apticket.j313ap.im4m";
    fixture_files(Some(identity), false, &[(path, &ticket)])
}

#[test]
fn embedded_raw_images_reject_mismatched_tags_and_leave_unknown_tags_unmapped() {
    let mut id = identity();
    for (name, path, data) in [
        ("BaseSystem", "base.dmg", b"base".as_slice()),
        ("Cryptex1,AppOS", "app.dmg", b"app"),
    ] {
        let mut entry = component_entry(path, data);
        dictionary_field_mut(&mut entry, "Info").remove("Img4PayloadType");
        manifest_mut(&mut id).insert(name.into(), entry);
    }
    let base = Sha384::digest(b"base");
    let app = Sha384::digest(b"app");
    for (x, y, tag) in [(&base, &app, b"bsys"), (&app, &base, b"bsys"), (&base, &app, b"orig")] {
        if tag == b"orig" {
            dictionary_field_mut(&mut manifest_mut(&mut id)["BaseSystem"], "Info")
                .insert("Img4PayloadType".into(), "orig".into());
        }
        let ticket = embedded_ticket(0x8103, 0x0a, &[(tag, x), (b"caos", y), (b"unkn", &base)]);
        let file = fixture_files(
            Some(id.clone()),
            false,
            &[
                ("Firmware/Manifests/restore/macOS Customer/apticket.j313ap.im4m", &ticket),
                ("base.dmg", b"base"),
                ("app.dmg", b"app"),
            ],
        );
        let result = Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default());
        if x == &base {
            let report = result.unwrap();
            let record = &report.im4m_manifests[0];
            assert_eq!(record.verified_digests, 2);
            assert_eq!(record.unmapped_payload_types, ["unkn"]);
            assert_eq!(record.identity_indexes, [1]);
        } else {
            assert!(format!("{:#}", result.unwrap_err()).contains("IM4M digest mismatch"));
        }
    }
}

#[test]
fn centauri_tickets_bind_wireless_hardware_to_the_selected_variants_ftab_tags() {
    let path = "Firmware/Manifests/restore/Customer Erase Install (IPSW)/centauri/centauri.j313ap.dev.im4m";
    let a = Sha384::digest(b"one");
    let b = Sha384::digest(b"two");
    let mut id = identity();
    id.value.as_dictionary_mut().unwrap().extend([
        ("Wireless1,ChipID".into(), 0x2026u64.into()),
        ("Wireless1,BoardID".into(), 0x841u64.into()),
        ("Wireless1,SecurityDomain".into(), 1u64.into()),
    ]);
    for (name, bytes) in [("Wireless1,First", b"one"), ("Wireless1,Second", b"two")] {
        manifest_mut(&mut id).insert(name.into(), component_entry("firmware.bin", bytes));
    }
    let pad = vec![42; 2 * 1024 * 1024];
    for (method, padding) in [
        (zip::CompressionMethod::Stored, &[][..]),
        (zip::CompressionMethod::Stored, &pad[..]),
        (zip::CompressionMethod::Deflated, &pad[..]),
    ] {
        let ftab = test_support::ftab(
            &[0; 4],
            &[(*b"rkos", b"one", 0), (*b"wftp", b"two", 0), (*b"more", padding, 0)],
        );
        for (board, digest) in [(0x841, &a), (0x841, &b), (0x842, &a)] {
            let ticket = embedded_ticket(0x2026, board, &[(b"rkos", digest), (b"wftp", &b)]);
            let file = fixture_compression(
                Some(id.clone()),
                false,
                &[(path, &ticket), ("firmware.bin", &ftab)],
                method,
            );
            let result = Ipsw::open(file.path())
                .unwrap()
                .verify_all_with_options(&Default::default());
            if board != 0x841 {
                assert!(format!("{:#}", result.unwrap_err()).contains("IM4M hardware mismatch"));
            } else if digest != &a {
                assert!(format!("{:#}", result.unwrap_err()).contains("IM4M digest mismatch"));
            } else {
                let report = result.unwrap();
                assert_eq!(report.incomplete_im4m(), 0);
                let record = &report.im4m_manifests[0];
                assert_eq!(record.identity_indexes, [1]);
                assert_eq!(record.verified_digests, 2);
                assert!(!record.signature_verified);
            }
        }
    }
}

#[test]
fn shared_payload_tag_matches_either_digest_but_counts_once() {
    let payload = im4p(b"test");
    let sha256 = sha2::Sha256::digest(&payload).to_vec();
    let sha384 = Sha384::digest(&payload).to_vec();
    let mut id = identity();
    let mut other = id.manifest().unwrap()["iBSS"].clone();
    other
        .as_dictionary_mut()
        .unwrap()
        .insert("Digest".into(), Value::Data(sha256.clone()));
    manifest_mut(&mut id).insert("OtherBootImage".into(), other);
    for (digest, expected) in [(sha256, vec![1]), (sha384, vec![0, 1])] {
        let file = ticket_fixture(id.clone(), &[(b"ibss", &digest)]);
        let report = Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default())
            .unwrap();
        let ticket = &report.im4m_manifests[0];
        assert_eq!(ticket.identity_indexes, expected);
        assert_eq!(ticket.verified_digests, 1);
        assert!(ticket.unmapped_payload_types.is_empty());
    }
}

#[test]
fn embedded_tickets_check_all_matching_identities_and_reject_mismatched_measurements() {
    let digest = Sha384::digest(im4p(b"test"));
    for corrupt in [false, true] {
        let mut expected = digest.to_vec();
        if corrupt {
            expected[0] ^= 1;
        }
        let file = ticket_fixture(identity(), &[(b"ibss", &expected)]);
        let result = Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default());
        assert_eq!(result.is_ok(), !corrupt);
        if let Ok(report) = result {
            assert_eq!(report.im4m_manifests[0].identity_indexes, [0, 1]);
            assert_eq!(report.im4m_manifests[0].verified_digests, 1);
            assert!(!report.im4m_manifests[0].signature_verified);
            for key in ["ApChipID", "ApBoardID"] {
                let mut ipsw = Ipsw::open(file.path()).unwrap();
                for id in identities_mut(&mut ipsw) {
                    id.as_dictionary_mut().unwrap().remove(key);
                }
                assert!(ipsw.verify_all_with_options(&Default::default()).is_err());
            }
        }
    }
}

#[test]
fn real_apple_restore_and_cryptex_tickets_match_their_manifest_and_payloads() {
    let manifest = Value::from_reader(Cursor::new(include_bytes!(
        "../../fixtures/ipsw-verification/BuildManifest-excerpt.plist"
    )))
    .unwrap();
    let members: std::collections::BTreeMap<String, String> =
        serde_json::from_str(include_str!("../../fixtures/ipsw-verification/members.json"))
            .unwrap();
    let fixture_data: std::collections::BTreeMap<&str, &[u8]> = std::collections::BTreeMap::from([
        (
            "Ap-BaseSystemTrustCache.im4p",
            include_bytes!("../../fixtures/ipsw-verification/Ap-BaseSystemTrustCache.im4p")
                .as_slice(),
        ),
        (
            "Cryptex1-AppTrustCache.im4p",
            include_bytes!("../../fixtures/ipsw-verification/Cryptex1-AppTrustCache.im4p")
                .as_slice(),
        ),
        (
            "restore.im4m",
            include_bytes!("../../fixtures/ipsw-verification/restore.im4m").as_slice(),
        ),
        (
            "cryptex.im4m",
            include_bytes!("../../fixtures/ipsw-verification/cryptex.im4m").as_slice(),
        ),
    ]);
    let files = members
        .iter()
        .map(|(path, source)| (path.as_str(), fixture_data[source.as_str()]))
        .collect::<Vec<_>>();
    for method in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let file = test_support::ipsw(&manifest, &files, method);
        let report = Ipsw::open(file.path())
            .unwrap()
            .verify_all_with_options(&Default::default())
            .unwrap();
        assert_eq!(report.manifest_digests, 2);
        assert_eq!(report.components.len(), 4);
        assert_eq!(report.im4m_manifests.len(), 2);
        for ticket in report.im4m_manifests {
            assert_eq!(ticket.identity_indexes, [0, 1]);
            assert_eq!(ticket.verified_digests, 1);
            assert!(!ticket.unmapped_payload_types.is_empty());
            assert!(!ticket.signature_verified);
            assert!(ticket.skipped_reason.is_none());
        }
    }
    let ticket = img4::Manifest::parse(fixture_data["restore.im4m"]).unwrap();
    assert_eq!(ticket.number(b"CHIP").unwrap(), Some(0x8103));
    assert_eq!(ticket.number(b"BORD").unwrap(), Some(0x26));
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/ipsw-verification/ipsw-reference.json"))
            .unwrap();
    use base64::Engine;
    for name in ["restore", "cryptex"] {
        let bytes = fixture_data[format!("{name}.im4m").as_str()];
        let manifest = img4::Manifest::parse(bytes).unwrap();
        let actual = manifest.digests().unwrap();
        let expected = reference["manifests"][name]["images"].as_object().unwrap();
        assert_eq!(actual.len(), expected.len());
        for (tag, values) in expected {
            let digest = base64::engine::general_purpose::STANDARD
                .decode(values["DGST"].as_str().unwrap())
                .unwrap();
            let tag: &[u8; 4] = tag.as_bytes().try_into().unwrap();
            assert_eq!(actual[tag], digest.as_slice());
        }
    }
}

#[test]
fn embedded_ticket_selection_continues_past_a_different_identity_for_the_same_hardware() {
    let mut id = identity();
    let mut bytes = im4p(b"test");
    let offset = img4::type_offset(&bytes).unwrap();
    bytes[offset..offset + 4].copy_from_slice(b"ibss");
    let digest = Sha384::digest(&bytes).to_vec();
    manifest_mut(&mut id)
        .get_mut("iBSS")
        .unwrap()
        .as_dictionary_mut()
        .unwrap()
        .insert("Digest".into(), Value::Data(digest.clone()));
    let file = ticket_fixture(id, &[(b"ibss", &digest)]);
    for key in ["MacOSVariant", "RecoveryVariant", "Variant"] {
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        let info = info_mut(&mut identities_mut(&mut ipsw)[1]);
        let variant = info.remove("MacOSVariant").unwrap();
        info.insert(key.into(), variant);
        let report = ipsw.verify_all_with_options(&Default::default()).unwrap();
        assert_eq!(report.im4m_manifests[0].identity_indexes, [1]);
    }
}

#[test]
fn embedded_ticket_summary_is_conservative_across_identities_in_either_order() {
    let digest = Sha384::digest(im4p(b"test"));
    let mut partial = identity();
    manifest_mut(&mut partial).remove("iBEC");
    let file = ticket_fixture(partial, &[(b"ibss", &digest), (b"ibec", &digest)]);
    for reversed in [false, true] {
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        if reversed {
            identities_mut(&mut ipsw).reverse();
        }
        let report = ipsw.verify_all_with_options(&Default::default()).unwrap();
        let ticket = &report.im4m_manifests[0];
        assert_eq!(ticket.identity_indexes, [0, 1]);
        assert_eq!(ticket.verified_digests, 1);
        assert_eq!(ticket.unmapped_payload_types, ["ibec"]);
    }
}
