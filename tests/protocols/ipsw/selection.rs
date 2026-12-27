use super::*;

#[test]
fn ipsw_identity_selection_and_stored_image_have_bounded_seeks() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let mut id = ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap();
    restore::preflight(&mut ipsw, &mut id).unwrap();
    assert_eq!(ipsw.component(&id, "iBSS").unwrap(), im4p(b"test"));
    let mut image = ipsw.image(id.path("OS").unwrap()).unwrap();
    let mut data = vec![];
    image.read_to_end(&mut data).unwrap();
    assert_eq!(data, im4p(b"test"));
    assert!(image.seek(SeekFrom::Start(image.size() + 1)).is_err());
    image.seek(SeekFrom::End(-1)).unwrap();
    let mut byte = [0];
    image.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'd']);
    assert_eq!(image.read(&mut byte).unwrap(), 0);
}

#[test]
fn ipsw_ambiguity_mismatch_and_missing_component_are_errors() {
    let extra = identity();
    let file = fixture(Some(extra), false);
    let ipsw = Ipsw::open(file.path()).unwrap();
    assert!(ipsw.select_behavior(&device_info(), None, Behavior::Erase).is_err());
    assert_eq!(
        ipsw.select_behavior(&device_info(), Some(1), Behavior::Erase)
            .unwrap()
            .index,
        1
    );
    let mut other = device_info();
    other.board_id += 1;
    assert!(ipsw.select_behavior(&other, Some(1), Behavior::Erase).is_err());
    let file = fixture(None, true);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    assert!(restore::preflight(&mut ipsw, &mut identity()).is_err());
}

#[test]
fn identity_selection_returns_an_owned_value_and_checks_later_entries() {
    let file = fixture(None, false);
    let ipsw = Ipsw::open(file.path()).unwrap();
    let mut selected = ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap();
    assert_eq!(selected.value, ipsw.identity(0).unwrap().value);
    assert!(ipsw.identity(1).is_err());
    let summaries = ipsw.identity_summaries().collect::<Result<Vec<_>>>().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].chip_id, selected.summary().unwrap().chip_id);
    selected
        .value
        .as_dictionary_mut()
        .unwrap()
        .insert("ApChipID".into(), 0u64.into());
    let unchanged = ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap();
    assert_eq!(unchanged.summary().unwrap().chip_id, u64::from(device_info().chip_id));
    assert_ne!(selected.value, unchanged.value);

    let mut malformed = identity();
    malformed
        .value
        .as_dictionary_mut()
        .unwrap()
        .insert("ApChipID".into(), "invalid".into());
    let file = fixture(Some(malformed), false);
    let ipsw = Ipsw::open(file.path()).unwrap();
    // Finding a match, even an explicitly selected one, must not hide a
    // malformed later identity that the original full scan would reject.
    for index in [None, Some(0)] {
        assert!(ipsw.select_behavior(&device_info(), index, Behavior::Erase).is_err());
    }
}

#[test]
fn automatic_identity_selection_follows_declared_variant_links_in_any_order() {
    let file = fixture(None, false);
    for key in ["MacOSVariant", "RecoveryVariant"] {
        let mut primary = identity();
        let info = info_mut(&mut primary.value);
        info.remove("MacOSVariant");
        info.insert("Variant".into(), "OpaquePrimary".into());
        info.insert(key.into(), "OpaqueCompanion".into());
        let mut companion = recovery_identity();
        info_mut(&mut companion.value).insert("Variant".into(), "OpaqueCompanion".into());
        for reversed in [false, true] {
            let mut ipsw = Ipsw::open(file.path()).unwrap();
            let values = if reversed {
                vec![companion.value.clone(), primary.value.clone()]
            } else {
                vec![primary.value.clone(), companion.value.clone()]
            };
            *identities_mut(&mut ipsw) = values;
            let selected = ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap();
            assert_eq!(selected.index, usize::from(reversed), "{key}");
            assert_eq!(selected.summary().unwrap().variant, "OpaquePrimary");
            let recovery = ipsw.recovery_identity(&device_info(), &selected).unwrap().unwrap();
            assert_eq!(recovery.index, usize::from(!reversed), "{key}");
            assert_eq!(recovery.summary().unwrap().variant, "OpaqueCompanion");
        }
    }
}

#[test]
fn variant_links_do_not_hide_multiple_roots_or_choose_across_hardware() {
    let file = fixture(Some(recovery_identity()), false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let values = identities_mut(&mut ipsw);
    values.push(identity().value);
    assert!(ipsw.select_behavior(&device_info(), None, Behavior::Erase).is_err());
    assert_eq!(
        ipsw.select_behavior(&device_info(), Some(0), Behavior::Erase)
            .unwrap()
            .index,
        0
    );
    assert_eq!(
        ipsw.select_behavior(&device_info(), Some(2), Behavior::Erase)
            .unwrap()
            .index,
        2
    );

    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let values = identities_mut(&mut ipsw);
    // A reference from another board must not suppress this board's identity.
    values[0]
        .as_dictionary_mut()
        .unwrap()
        .insert("ApBoardID".into(), "0x0b".into());
    assert_eq!(ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap().index, 1);
}

#[test]
fn cyclic_variant_links_require_an_explicit_identity() {
    let file = fixture(Some(recovery_identity()), false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let values = identities_mut(&mut ipsw);
    info_mut(&mut values[1])
        .insert("RecoveryVariant".into(), "Customer Erase Install (IPSW)".into());
    let error = ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap_err();
    assert!(error.to_string().contains("variant reference cycle"), "{error:#}");
    assert!(ipsw.select_behavior(&device_info(), Some(0), Behavior::Erase).is_ok());
}

#[test]
fn optional_recovery_identity_distinguishes_absence_from_ambiguity() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let mut bridge = identity();
    info_mut(&mut bridge.value).remove("MacOSVariant");
    assert!(ipsw.recovery_identity(&device_info(), &bridge).unwrap().is_none());
    assert!(ipsw.recovery_identity(&device_info(), &identity()).is_err());
    let identities = identities_mut(&mut ipsw);
    identities.push(recovery_identity().value);
    // MacOSVariant explicitly links the companion identity; it is not another
    // DFU entry point with the same restore behavior.
    assert_eq!(ipsw.select_behavior(&device_info(), None, Behavior::Erase).unwrap().index, 0);
    assert_eq!(
        ipsw.select_behavior(&device_info(), Some(0), Behavior::Erase)
            .unwrap()
            .index,
        0
    );
    assert_eq!(
        ipsw.select_behavior(&device_info(), Some(1), Behavior::Erase)
            .unwrap()
            .index,
        1
    );
    assert_eq!(ipsw.recovery_identity(&device_info(), &identity()).unwrap().unwrap().index, 1);
    identities_mut(&mut ipsw).push(recovery_identity().value);
    assert!(ipsw.recovery_identity(&device_info(), &identity()).is_err());
}

#[test]
fn mismatched_recovery_security_domain_is_rejected_before_preparing_images() {
    let mut recovery = recovery_identity();
    recovery
        .value
        .as_dictionary_mut()
        .unwrap()
        .insert("ApSecurityDomain".into(), 2u64.into());
    let file = fixture(Some(recovery), false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let error = ipsw.check_filesystems(&identity()).unwrap_err();
    assert!(error.to_string().contains("ApSecurityDomain"), "{error:#}");
}

#[test]
fn recovery_preflight_accepts_os_only_but_rejects_missing_or_invalid_paths() {
    let mut id = recovery_identity();
    let manifest = manifest_mut(&mut id);
    manifest.retain(|key, _| key == "OS");
    let file = fixture(Some(id), false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let mut id = ipsw.recovery_identity(&device_info(), &identity()).unwrap().unwrap();
    ipsw.validate_identity(&mut id).unwrap();
    assert!(restore::preflight(&mut ipsw, &mut id).is_err());
    for bad in ["Firmware/missing", "../OS"] {
        manifest_mut(&mut id)
            .insert("Other".into(), wire::dict([("Info", wire::dict([("Path", bad.into())]))]));
        assert!(ipsw.validate_identity(&mut id).is_err());
    }
}

#[test]
fn preflight_rejects_corrupt_boot_components_and_invalid_digest_types() {
    let file = fixture(None, false);
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let mut id = identity();
    for digest in [Value::Data(vec![0; 48]), "invalid".into()] {
        manifest_mut(&mut id)
            .get_mut("iBEC")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert("Digest".into(), digest);
        assert!(restore::preflight(&mut ipsw, &mut id).is_err());
    }
}
