use super::*;

#[path = "restore/async_requests.rs"]
mod async_requests_tests;
#[path = "restore/boot_objects.rs"]
mod boot_objects_tests;
#[path = "restore/images.rs"]
mod images_tests;

#[test]
fn restore_capability_tables_match_26a434_compatibility_contract() {
    // Independently extracted from restored_update, including both comparisons
    // in is_host_compatible, rather than only the messages named in one failure.
    let contract: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/restored-26A434-capabilities.json"))
            .unwrap();
    let compatible = |sender: &plist::Dictionary, receiver: &plist::Dictionary| {
        sender.iter().all(|(name, optional)| {
            receiver.contains_key(name) || optional.as_boolean() == Some(true)
        })
    };
    for behavior in ["Erase", "Update"] {
        let mut id = identity();
        info_mut(&mut id.value).insert("RestoreBehavior".into(), behavior.into());
        let request = wire::dict([
            ("Request", "StartRestore".into()),
            ("RestoreOptions", restore::options(&id).unwrap()),
        ]);
        let mut frame = Cursor::new(Vec::new());
        wire::send(&mut frame, &request).unwrap();
        frame.set_position(0);
        let request = wire::receive(&mut frame).unwrap();
        for table in ["SupportedMessageTypes", "SupportedDataTypes"] {
            let device =
                wire::dict(contract[table].as_object().unwrap().iter().map(|(name, optional)| {
                    (name.clone(), Value::Boolean(optional.as_bool().unwrap()))
                }));
            let device = device.as_dictionary().unwrap();
            assert_eq!(
                device.len(),
                if table == "SupportedMessageTypes" {
                    18
                } else {
                    68
                }
            );
            let host = wire::get(&request, &["RestoreOptions", table])
                .unwrap()
                .as_dictionary()
                .unwrap();
            assert!(compatible(device, host), "{behavior}: {table}, device to host");
            assert!(compatible(host, device), "{behavior}: {table}, host to device");
            for (name, optional) in host {
                if let Some(expected) = device.get(name) {
                    assert_eq!(expected, optional, "{behavior}: {table}.{name}");
                } else {
                    assert_eq!(optional.as_boolean(), Some(true), "{table}.{name}");
                }
            }
            // Every required device entry is checked, including FileData field
            // names and legacy vocabulary that must not enable async handlers.
            for (name, optional) in device {
                if optional.as_boolean() == Some(false) {
                    let mut missing = host.clone();
                    missing.remove(name);
                    assert!(!compatible(device, &missing), "{behavior}: {table}.{name}");
                }
            }
        }
        assert!(
            wire::get(&request, &["RestoreOptions", "SupportedMessageTypes", "FDRSubmit"]).is_err()
        );
        assert_eq!(
            wire::get(&request, &["RestoreOptions", "SupportedMessageTypes", "CrashLog"])
                .unwrap()
                .as_boolean(),
            Some(true)
        );
        for name in ["AuthInstallCACert", "RecoveryOSIBEC", "OverlayRootDataForKey"] {
            assert!(wire::get(&request, &["RestoreOptions", "SupportedDataTypes", name]).is_err());
        }
    }
}

#[test]
fn revive_selects_only_upgrade_and_omits_formatting_options_and_boot_argument() {
    use zalivka::ipsw::Behavior;
    let mut upgrade = identity();
    info_mut(&mut upgrade.value).extend([
        ("RestoreBehavior".into(), "Update".into()),
        ("Variant".into(), "Customer Upgrade Install (IPSW)".into()),
    ]);
    let file = fixture(Some(upgrade.clone()), false);
    let ipsw = Ipsw::open(file.path()).unwrap();
    assert_eq!(ipsw.select_behavior(&device_info(), None, Behavior::Update).unwrap().index, 1);
    assert!(ipsw.select_behavior(&device_info(), Some(0), Behavior::Update).is_err());
    let erase_only = fixture(None, false);
    assert!(
        Ipsw::open(erase_only.path())
            .unwrap()
            .select_behavior(&device_info(), None, Behavior::Update)
            .is_err()
    );
    let options = restore::options(&upgrade).unwrap();
    assert_eq!(wire::string(&options, &["AuthInstallRestoreBehavior"]).unwrap(), "Update");
    assert!(!boolean(&options, &["CreateFilesystemPartitions"]));
    assert!(!boolean(&options, &["FormatForAPFS"]));
    assert!(!restore::boot_arguments(&upgrade).unwrap().contains("reformat"));
    assert!(
        restore::boot_arguments(&identity())
            .unwrap()
            .contains("nand-enable-reformat=1")
    );
}

#[test]
fn only_explicit_successful_final_status_counts() {
    let message =
        |status| wire::dict([("MsgType", "StatusMsg".into()), ("Status", Value::Integer(status))]);
    restore::validate_final_status(&message(0u64.into())).unwrap();
    assert!(restore::validate_final_status(&message(6u64.into())).is_err());
    assert!(
        restore::validate_final_status(&wire::dict([("MsgType", "StatusMsg".into())])).is_err()
    );
    let mut failed = message(0u64.into());
    failed.as_dictionary_mut().unwrap().insert("AMRError".into(), 53u64.into());
    assert!(restore::validate_final_status(&failed).is_err());
}

#[test]
fn signed_final_failures_preserve_the_device_error_after_plist_framing() {
    for (status, amr) in [(-1i64, -1i64), (0, -1), (-1, 0), (6, 53)] {
        let message = wire::dict([
            ("MsgType", "StatusMsg".into()),
            ("Status", status.into()),
            ("AMRError", amr.into()),
            ("Log", "ipd update failed with code 0x00000001".into()),
        ]);
        for binary in [false, true] {
            let mut bytes = Vec::new();
            if binary {
                wire::send_binary(&mut bytes, &message).unwrap();
            } else {
                wire::send(&mut bytes, &message).unwrap();
            }
            let received = wire::receive(&mut Cursor::new(bytes)).unwrap();
            let error = restore::validate_final_status(&received).unwrap_err();
            let error = format!("{error:#}");
            assert!(error.contains(&format!("Status={status}, AMRError={amr}")), "{error}");
            assert!(error.contains("ipd update failed"), "{error}");
        }
    }
    for key in ["Status", "AMRError"] {
        for value in [true.into(), (-1.0f64).into(), "0".into()] {
            let mut message = wire::dict([
                ("MsgType", "StatusMsg".into()),
                ("Status", 0i64.into()),
                ("AMRError", 0i64.into()),
            ]);
            message.as_dictionary_mut().unwrap().insert(key.into(), value);
            let error = restore::validate_final_status(&message).unwrap_err();
            assert!(format!("{error:#}").contains(&format!("StatusMsg.{key}")));
        }
    }
}

#[test]
fn restored_dispatch_transfers_identity_ticket_signed_boot_object_and_asr_image() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let initiate = wire::xml(&wire::dict([("Command", "Initiate".into())])).unwrap();
    let payload = wire::xml(&wire::dict([("Command", "Payload".into())])).unwrap();
    let (session, mut main, output) = mock_restored([
        syn_ack(12345, 2),
        tcp(12345, 2, 1, 1, 0x10, &[initiate, payload].concat()),
    ]);
    for kind in [
        "BuildIdentityDict",
        "BuildIdentityDictV2",
        "RootTicket",
        "PersonalizedBootObjectV3",
        "SystemImageData",
    ] {
        let message = wire::dict([
            ("MsgType", "DataRequestMsg".into()),
            ("DataType", kind.into()),
            ("Arguments", wire::dict([("ImageName", "iBSS".into())])),
            (
                "DataPort",
                if kind == "SystemImageData" {
                    12345u64
                } else {
                    0u64
                }
                .into(),
            ),
        ]);
        state.serve(&session, &mut main, &message).unwrap();
    }
    let mut control = mux_output(&output, 62078);
    let asr = mux_output(&output, 12345).into_inner();
    let id = wire::receive(&mut control).unwrap();
    assert!(wire::get(&id, &["BuildIdentityDict"]).is_ok());
    assert_eq!(wire::receive(&mut control).unwrap(), id);
    let root = wire::receive(&mut control).unwrap();
    assert_eq!(data_field(&root, &["RootTicketData"]), ticket());
    let object = wire::receive(&mut control).unwrap();
    let data = data_field(&object, &["FileData"]);
    assert!(data.windows(4).any(|w| w == b"IMG4"));
    assert!(boolean(&wire::receive(&mut control).unwrap(), &["FileDataDone"]));
    assert!(asr.ends_with(&im4p(b"test")));
}

#[test]
fn ticket_selection_uses_request_type_with_distinct_macos_identity() {
    let normal = ticket();
    let mut fields = img4::element(0x16, b"IM4M");
    fields.extend(img4::element(4, b"recovery-ticket"));
    let recovery = img4::element(0x30, &fields);
    let file = fixture(Some(recovery_identity()), false);
    let mut state = restore::RestoreSession {
        ipsw: Ipsw::open(file.path()).unwrap(),
        context: Arc::new(restore::RestoreContext {
            restore: restore::SignedIdentity {
                identity: identity(),
                ticket: wire::dict([("ApImg4Ticket", Value::Data(normal.clone()))]),
            },
            recovery: Some(restore::SignedIdentity {
                identity: recovery_identity(),
                ticket: wire::dict([("ApImg4Ticket", Value::Data(recovery.clone()))]),
            }),
            device: device_info(),
            assets: net::AssetClient::default(),
        }),
    };
    let (session, mut main, output) = mock_restored([]);
    let request = |kind: &str, is_recovery| {
        wire::dict([
            ("MsgType", "DataRequestMsg".into()),
            ("DataType", kind.into()),
            (
                "Arguments",
                wire::dict([
                    ("IsRecoveryOS", Value::Boolean(is_recovery)),
                    ("ImageName", "KernelCache".into()),
                    ("FWOverrideKey", "RecoveryOSKernelCache".into()),
                ]),
            ),
        ])
    };
    let mut root_request = request("RootTicket", false);
    root_request
        .as_dictionary_mut()
        .unwrap()
        .insert("DataPort".into(), 0u64.into());
    state.serve(&session, &mut main, &root_request).unwrap();
    state.serve(&session, &mut main, &request("RootTicket", true)).unwrap();
    state
        .serve(&session, &mut main, &request("RecoveryOSRootTicketData", true))
        .unwrap();
    state
        .serve(&session, &mut main, &request("PersonalizedBootObjectV3", true))
        .unwrap();
    state
        .serve(&session, &mut main, &request("RecoveryOSFileAssetImage", true))
        .unwrap();
    for (name, flag) in [("KernelCache", "IsLoadedByiBoot"), ("iBSS", "IsLoadedByiBootStage1")] {
        info_mut(
            &mut manifest_mut(&mut context_mut(&mut state).recovery.as_mut().unwrap().identity)
                [name],
        )
        .insert(flag.into(), true.into());
    }
    state
        .serve(&session, &mut main, &request("RecoveryOSIBootFWFilesImages", true))
        .unwrap();
    context_mut(&mut state).recovery = None;
    assert!(
        state
            .serve(&session, &mut main, &request("RecoveryOSRootTicketData", true))
            .is_err()
    );
    let mut input = mux_output(&output, 62078);
    for expected in [&normal, &normal, &recovery] {
        let reply = wire::receive(&mut input).unwrap();
        assert_eq!(data_field(&reply, &["RootTicketData"]), expected);
    }
    let object = wire::receive(&mut input).unwrap();
    let data = data_field(&object, &["FileData"]);
    let (root, _) = img4::parse(data).unwrap();
    let (_, fields) = img4::parse(root.content).unwrap();
    let (_, fields) = img4::parse(fields).unwrap();
    let (signed_ticket, _) = img4::parse(fields).unwrap();
    assert_eq!(signed_ticket.tag, 0xa0);
    assert_eq!(signed_ticket.content, normal);
    assert!(boolean(&wire::receive(&mut input).unwrap(), &["FileDataDone"]));
    let asset = wire::receive(&mut input).unwrap();
    let data = data_field(&asset, &["AdditionalBootImages"]);
    let group = wire::receive(&mut input).unwrap();
    let images = wire::get(&group, &["AdditionalBootImages"])
        .unwrap()
        .as_dictionary()
        .unwrap();
    assert_eq!(images.len(), 2);
    for data in [
        data,
        images["KernelCache"].as_data().unwrap(),
        images["iBSS"].as_data().unwrap(),
    ] {
        let (root, _) = img4::parse(data).unwrap();
        let (_, fields) = img4::parse(root.content).unwrap();
        let (_, fields) = img4::parse(fields).unwrap();
        let (signed_ticket, _) = img4::parse(fields).unwrap();
        assert_eq!(signed_ticket.content, recovery);
    }
    assert_eq!(input.position(), input.get_ref().len() as u64);
}

#[test]
fn malformed_request_selectors_fail_without_serving_the_primary_identity_or_all_images() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([]);
    for (kind, arguments) in [
        ("BuildIdentityDict", false.into()),
        ("BuildIdentityDict", wire::dict([("IsRecoveryOS", "false".into())])),
        ("BuildIdentityDict", wire::dict([("Variant", false.into())])),
        ("BuildIdentityDict", wire::dict([("Variant", "".into())])),
        ("FUDData", wire::dict([("ImageName", false.into())])),
        ("FUDData", wire::dict([("ImageName", "".into())])),
        ("FUDData", wire::dict([("FUDImageList", "false".into())])),
        (
            "PersonalizedData",
            wire::dict([("ImageType", "FutureFlag".into()), ("ImageList", 0u64.into())]),
        ),
    ] {
        let message = wire::dict([("DataType", kind.into()), ("Arguments", arguments.clone())]);
        assert!(state.serve(&session, &mut main, &message).is_err(), "{kind}: {arguments:?}");
    }
    assert!(mux_output(&output, 62078).get_ref().is_empty());
}

#[test]
fn malformed_manifest_image_selector_is_not_treated_as_false() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([]);
    for (kind, flag, args) in [
        ("FUDData", "IsFUDFirmware", wire::dict([("FUDImageList", true.into())])),
        ("PersonalizedData", "FutureFlag", wire::dict([("ImageType", "FutureFlag".into())])),
    ] {
        info_mut(&mut manifest_mut(&mut context_mut(&mut state).restore.identity)["iBSS"])
            .insert(flag.into(), "false".into());
        let message = wire::dict([("DataType", kind.into()), ("Arguments", args)]);
        assert!(state.serve(&session, &mut main, &message).is_err());
    }
    assert!(mux_output(&output, 62078).get_ref().is_empty());
}

#[test]
fn malformed_global_manifest_metadata_does_not_take_the_optional_path() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    let (session, mut main, output) = mock_restored([]);
    for (key, invalid) in [
        ("Variant", Value::Boolean(false)),
        ("Variant", "".into()),
        ("GlobalManifestOptional", "false".into()),
        ("GlobalManifestPrefix", false.into()),
        ("GlobalManifestSuffix", false.into()),
    ] {
        let mut args = wire::dict([
            ("ImageName", "__GlobalManifest__".into()),
            ("GlobalManifestPrefix", "apticket".into()),
            ("GlobalManifestSuffix", "".into()),
        ]);
        args.as_dictionary_mut().unwrap().insert(key.into(), invalid);
        let message = wire::dict([("DataType", "SourceBootObjectV4".into()), ("Arguments", args)]);
        assert!(state.serve(&session, &mut main, &message).is_err(), "{key}");
    }
    assert!(mux_output(&output, 62078).get_ref().is_empty());
}

#[test]
fn malformed_present_recovery_assets_are_errors_instead_of_no_asset_replies() {
    let file = fixture(None, false);
    let mut state = restore_state(file.path());
    context_mut(&mut state).recovery = Some(restore::SignedIdentity {
        identity: recovery_identity(),
        ticket: wire::dict([("ApImg4Ticket", Value::Data(ticket()))]),
    });
    let (session, mut main, output) = mock_restored([]);
    for entry in [
        Value::Boolean(false),
        wire::dict([(
            "Info",
            wire::dict([("Path", false.into()), ("IsLoadedByiBoot", true.into())]),
        )]),
        wire::dict([("Info", wire::dict([("IsLoadedByiBoot", "false".into())]))]),
    ] {
        manifest_mut(&mut context_mut(&mut state).recovery.as_mut().unwrap().identity)
            .insert("FutureAsset".into(), entry);
        for kind in ["RecoveryOSFileAssetImage", "RecoveryOSIBootFWFilesImages"] {
            let message = wire::dict([
                ("DataType", kind.into()),
                ("Arguments", wire::dict([("FWOverrideKey", "RecoveryOSFutureAsset".into())])),
            ]);
            assert!(state.serve(&session, &mut main, &message).is_err(), "{kind}");
        }
    }
    assert!(mux_output(&output, 62078).get_ref().is_empty());
}

#[test]
fn recovery_ticket_has_recovery_images_and_local_policy_uses_device_arguments() {
    let mut id = identity();
    manifest_mut(&mut id)
        .get_mut("OS")
        .unwrap()
        .as_dictionary_mut()
        .unwrap()
        .insert("Trusted".into(), false.into());
    assert!(wire::get(&tss::request(&device_info(), &id).unwrap(), &["OS"]).is_ok());
    let recovery = tss::recovery_request(&device_info(), &id).unwrap();
    assert!(wire::get(&recovery, &["Ap,LocalBoot"]).is_err());
    assert!(wire::get(&recovery, &["OS"]).is_ok());
    assert!(wire::get(&recovery, &["iBSS"]).is_ok());
    let args = wire::dict([
        ("Ap,NextStageIM4MHash", Value::Data(vec![5; 48])),
        ("Ap,RecoveryOSPolicyNonceHash", Value::Data(vec![6; 48])),
        ("Ap,VolumeUUID", "00112233-4455-6677-8899-aabbccddeeff".into()),
    ]);
    let policy = tss::local_policy_request(&device_info(), &ticket(), Some(&args)).unwrap();
    assert!(boolean(&policy, &["Ap,LocalBoot"]));
    assert!(wire::get(&policy, &["ApNonce"]).is_err());
    assert_eq!(data_field(&policy, &["Ap,VolumeUUID"]).len(), 16);
}

#[test]
fn recovery_local_boot_is_only_used_as_a_rule_parameter() {
    let mut id = identity();
    info_mut(&mut manifest_mut(&mut id)["OS"]).insert(
        "RestoreRequestRules".into(),
        Value::Array(vec![wire::dict([
            ("Conditions", wire::dict([("Ap,LocalBoot", false.into())])),
            ("Actions", wire::dict([("EPRO", false.into())])),
        ])]),
    );
    let device = device_info();
    let request = tss::recovery_request(&device, &id).unwrap();
    assert!(wire::get(&request, &["Ap,LocalBoot"]).is_err());
    assert_eq!(wire::get(&request, &["OS", "EPRO"]).unwrap(), &Value::Boolean(false));
    assert_eq!(data_field(&request, &["ApNonce"]), device.ap_nonce);
    assert_eq!(
        wire::get(&request, &["UniqueBuildID"]).unwrap(),
        wire::get(&id.value, &["UniqueBuildID"]).unwrap()
    );
}

#[test]
fn diagnostic_query_uses_the_existing_stream_and_does_not_start_a_restore() {
    let reply = wire::dict([("HardwareInfo", wire::dict([("UniqueChipID", 123u64.into())]))]);
    let mut frame = Vec::new();
    wire::send_binary(&mut frame, &reply).unwrap();
    let mut stream = Duplex::fragmented(frame, 1);
    assert_eq!(restore::query_value(&mut stream, "HardwareInfo").unwrap(), reply);
    let mut request = Cursor::new(stream.output);
    assert_eq!(
        wire::receive(&mut request).unwrap(),
        wire::dict([
            ("Request", "QueryValue".into()),
            ("QueryKey", "HardwareInfo".into()),
            ("Label", "zalivka".into()),
        ])
    );
    assert_eq!(request.position(), request.get_ref().len() as u64);
}
