//! Exercise the real restore coordinator with local USB peers and unsigned
//! measurement fixtures. No physical device or network is used.
use super::*;
use crate::{
    img4,
    test_support::{FIXTURE_COMPONENTS, identity, im4p, measurement_property, measurement_ticket},
    usb::RecoveryTransport,
};
use asn1_rs::ToDer;
use sha1::{Digest, Sha1};
use std::{cell::RefCell, rc::Rc};

struct BootPeer {
    info: DeviceInfo,
    trace: Rc<RefCell<Vec<String>>>,
}

impl boot::BootUsb for BootPeer {
    fn info(&self) -> &DeviceInfo {
        &self.info
    }
}

impl BootPeer {
    fn image(&self, data: &[u8]) -> Result<()> {
        ensure!(data.windows(4).any(|s| s == b"IMG4"), "missing IMG4");
        let p = data.windows(4).position(|s| s == b"IM4P").context("missing IM4P")?;
        self.trace
            .borrow_mut()
            .push(std::str::from_utf8(&data[p + 6..p + 10])?.into());
        Ok(())
    }
}

impl RecoveryTransport for BootPeer {
    fn control_in(&mut self, kind: u8, request: u8, _: u16, _: u16, _: u16) -> Result<Vec<u8>> {
        match (kind, request) {
            (0xa1, 5) => Ok(vec![2]),
            (0xa1, 3) => Ok(vec![0, 0, 0, 0, 5, 0]),
            (0xc0, 0) => Ok(vec![0]),
            other => anyhow::bail!("unexpected read {other:?}"),
        }
    }

    fn control_out(
        &mut self,
        kind: u8,
        request: u8,
        block: u16,
        _: u16,
        data: &[u8],
    ) -> Result<()> {
        match (kind, request) {
            (0x21, 1) if self.info.mode == Mode::PortDfu => match block {
                0 => {
                    assert_eq!(data.len(), 64);
                    assert_eq!(&data[..4], &0xace00003u32.to_le_bytes());
                    self.trace.borrow_mut().push("ace3".into());
                }
                1 => assert_eq!(data, b"ABCDEFticketGHI"),
                2 => assert!(data.is_empty()),
                _ => panic!("unexpected controller packet"),
            },
            (0x21, 1) if !data.is_empty() => {
                assert_eq!(self.info.mode, Mode::Dfu);
                self.image(data)?;
            }
            (0x21, 1) | (0x41, 0) => assert!(data.is_empty()),
            (0x40, _) => {
                assert_eq!(self.info.mode, Mode::Recovery);
                let command = std::str::from_utf8(data.strip_suffix(&[0]).unwrap())?;
                assert_eq!(request == 1, matches!(command, "go" | "bootx"));
                if !command.starts_with("getenv ") {
                    self.trace.borrow_mut().push(command.into());
                }
            }
            other => anyhow::bail!("unexpected write {other:?}"),
        }
        Ok(())
    }

    fn bulk_out(&mut self, data: &[u8]) -> Result<()> {
        assert_eq!(self.info.mode, Mode::Recovery);
        self.image(data)
    }

    fn reset(&mut self) -> Result<()> {
        self.trace.borrow_mut().push("reset".into());
        Ok(())
    }
}

fn archive(identities: Vec<Value>, extra: &[(&str, &[u8])]) -> tempfile::NamedTempFile {
    let manifest = wire::dict([
        ("BuildIdentities", Value::Array(identities)),
        ("SupportedProductTypes", Value::Array(vec!["MacBookAir10,1".into()])),
    ]);
    let bytes = im4p(b"test");
    let paths = FIXTURE_COMPONENTS.map(|name| format!("Firmware/{name}"));
    let mut files: Vec<_> = paths.iter().map(|name| (name.as_str(), bytes.as_slice())).collect();
    files.extend_from_slice(extra);
    crate::test_support::ipsw(&manifest, &files, zip::CompressionMethod::Deflated)
}

fn controller() -> DeviceInfo {
    let mut port =
        DeviceInfo::parse("CPID:22 BDID:26810300 ECID:2a SDOM:01 CPFM:03 PREV:20", Mode::PortDfu)
            .unwrap();
    port.set_nonces("NONC:01020304").unwrap();
    port
}

fn fixture(behavior: Behavior, mode: u64) -> (tempfile::NamedTempFile, DeviceInfo, Identity) {
    let mut device =
        DeviceInfo::parse("CPID:8103 BDID:26 ECID:000123456789abcd SDOM:01 CPFM:03", Mode::Dfu)
            .unwrap();
    device.set_nonces("NONC:0011223344556677 SNON:8899aabb").unwrap();
    let mut id = identity();
    id.value
        .as_dictionary_mut()
        .unwrap()
        .insert("ApBoardID".into(), 0x26u64.into());
    info_mut(&mut id.value).insert("RestoreAttestationMode".into(), mode.into());
    let mut recovery = id.value.clone();
    info_mut(&mut recovery).remove("MacOSVariant");
    info_mut(&mut recovery).insert("Variant".into(), "macOS Customer".into());
    info_mut(&mut id.value).insert("RestoreBehavior".into(), behavior.name().into());
    if behavior == Behavior::Update {
        info_mut(&mut id.value).insert("Variant".into(), "Customer Upgrade Install (IPSW)".into());
    }
    let board = u64::from(controller().board_id);
    let firmware = port_dfu::tests::uarp(board, 32, 63);
    id.value.as_dictionary_mut().unwrap().extend([
        ("USBPortController1,ChipID".into(), 0x22u64.into()),
        ("USBPortController1,BoardID".into(), board.into()),
        ("USBPortController1,SecurityDomain".into(), 1u64.into()),
    ]);
    manifest_mut(&mut id).insert(
        "USBPortController1,USBFirmware".into(),
        wire::dict([
            ("Digest", Value::Data(sha2::Sha256::digest(b"GHI").to_vec())),
            ("Info", wire::dict([("Path", "controller.uarp".into())])),
        ]),
    );
    let file = archive(vec![recovery, id.value.clone()], &[("controller.uarp", &firmware)]);
    (file, device, id)
}

fn response(request: &Value, id: &Identity) -> Result<Value> {
    let mut hardware = Vec::new();
    for (tag, name) in [
        (b"CHIP", "ApChipID"),
        (b"BORD", "ApBoardID"),
        (b"SDOM", "ApSecurityDomain"),
        (b"ECID", "ApECID"),
    ] {
        hardware.extend(measurement_property(tag, &number_field(request, &[name]).to_der_vec()?));
    }
    let mut objects = measurement_property(b"MANP", &img4::element(0x31, &hardware));
    for (name, entry) in wire::dictionary(request)? {
        if entry.as_dictionary().is_none() || !wire::flag(entry, &["Trusted"])? {
            continue;
        }
        let tag = if name == "Ap,LocalPolicy" {
            *b"lpol"
        } else {
            id.payload_type(name)?.unwrap()
        };
        let digest =
            measurement_property(b"DGST", &img4::element(4, data_field(entry, &["Digest"])));
        objects.extend(measurement_property(&tag, &img4::element(0x31, &digest)));
    }
    Ok(measurement_ticket(&objects))
}

#[test]
fn dfu_to_ack_runs_revive_and_erase_with_a_nonce_change_and_a_shared_asr_image() {
    for behavior in [Behavior::Erase, Behavior::Update] {
        let (file, device, id) = fixture(behavior, 0);
        let initial = if behavior == Behavior::Erase {
            controller()
        } else {
            device.clone()
        };
        let mut prepared =
            PreparedRestore::new(Ipsw::open(file.path()).unwrap(), &initial, None, behavior, None)
                .unwrap();
        assert_eq!(prepared.identity.index, 1);
        assert_eq!(prepared.recovery.as_ref().unwrap().index, 0);
        let mut recovery = device.clone();
        recovery.mode = Mode::Recovery;
        recovery.security_domain = None;
        recovery.set_nonces("NONC:1021324354657687 SNON:01234567").unwrap();
        let trace = Rc::new(RefCell::new(Vec::new()));
        let peer = |info| BootPeer { info, trace: trace.clone() };
        let usb = if initial.mode == Mode::PortDfu {
            let usb = port_dfu::boot_controller(
                &mut prepared.ipsw,
                peer(initial),
                &prepared.identity,
                |request| {
                    assert_eq!(number_field(request, &["USBPortController1,ECID"]), 42);
                    assert_eq!(data_field(request, &["USBPortController1,Nonce"]), &[4, 3, 2, 1]);
                    Ok(wire::dict([("USBPortController1,Ticket", Value::Data(b"ticket".to_vec()))]))
                },
                || Ok(peer(device.clone())),
            )
            .unwrap();
            assert_eq!(trace.take(), ["ace3", "reset"]);
            usb
        } else {
            peer(initial)
        };
        let mut signing = Vec::new();
        let mut output = Vec::new();
        let mut asr = request(true, "RecoveryOSASRImage");
        asr.as_dictionary_mut().unwrap().insert("DataPort".into(), 12346u64.into());
        let source = wire::dict([
            ("MsgType", "DataRequestMsg".into()),
            ("DataType", "SourceBootObjectV4".into()),
            ("Arguments", wire::dict([("ImageName", "OS".into()), ("IsRecoveryOS", true.into())])),
        ]);
        let mut attempt = Some(Attempt::new(
            vec![
                request(false, "RootTicket"),
                request(false, "RecoveryOSRootTicketData"),
                asr,
                source,
                serde_json::from_str(include_str!(
                    "../../fixtures/restored-final-status-26A434.json"
                ))
                .unwrap(),
            ],
            End::Close,
        ));
        prepared
            .start(
                usb,
                net::AssetClient::default(),
                |ecid, mode| {
                    assert_eq!(ecid, device.ecid);
                    assert_eq!(mode, Some(Mode::Recovery));
                    Ok(peer(recovery.clone()))
                },
                |request| {
                    assert_eq!(number_field(request, &["ApECID"]), device.ecid);
                    let nonce = data_field(request, &["ApNonce"]);
                    assert_eq!(
                        nonce,
                        if signing.is_empty() {
                            &device.ap_nonce
                        } else {
                            &recovery.ap_nonce
                        }
                    );
                    signing.push(wire::dictionary(request)?.contains_key("Ap,LocalPolicy"));
                    response(request, &id)
                },
                |info| {
                    assert_eq!(info.ap_nonce, recovery.ap_nonce);
                    assert_eq!(info.security_domain, device.security_domain);
                    attempt.take().unwrap().connect(&mut output, info)
                },
            )
            .unwrap();
        assert_eq!(signing, [false, false, true, false]);
        let args = boot_arguments(&id).unwrap();
        assert_eq!(args.contains("reformat"), behavior == Behavior::Erase);
        assert_eq!(
            *trace.borrow(),
            [
                "ibss",
                "reset",
                "lpol",
                "lpolrestore",
                "setenv auto-boot false",
                "saveenv",
                args,
                "ibec",
                "go",
                "setenv auto-boot false",
                "saveenv",
                args,
                "rdsk",
                "ramdisk",
                "rdtr",
                "devicetree",
                "rkrn",
                "bootx"
            ]
        );
        let image = im4p(b"test");
        let stream = bytes_on(&output[0], 12346);
        assert!(
            stream.ends_with(&[&image[3..10], image.as_slice(), &Sha1::digest(&image)].concat())
        );
        let capture = Run {
            result: Ok(()),
            output,
            events: Arc::default(),
        };
        let frames = replies(&capture, 0, RESTORED_PORT);
        assert_eq!(
            wire::string(&frames[0], &["RestoreOptions", "AuthInstallRestoreBehavior"]).unwrap(),
            behavior.name()
        );
        assert_eq!(
            boolean(&frames[0], &["RestoreOptions", "FormatForAPFS"]),
            behavior == Behavior::Erase
        );
        assert_eq!(frames.len(), 6);
        for ticket in &frames[1..3] {
            assert!(!data_field(ticket, &["RootTicketData"]).is_empty());
        }
        assert_eq!(data_field(&frames[3], &["FileData"]), image);
        assert!(boolean(&frames[4], &["FileDataDone"]));
        assert_eq!(wire::string(&frames[5], &["MsgType"]).unwrap(), "ReceivedFinalStatusMsg");
    }
}

#[test]
fn bridgeos_boot_uses_two_dfu_uploads_and_no_companion_or_local_policy() -> Result<()> {
    let mut device =
        DeviceInfo::parse("CPID:8012 BDID:0a ECID:000123456789abcd SDOM:01 CPFM:03", Mode::Dfu)?;
    device.set_nonces("NONC:0011223344556677 SNON:8899aabb")?;
    let mut id = identity();
    id.value
        .as_dictionary_mut()
        .unwrap()
        .insert("ApChipID".into(), 0x8012u64.into());
    info_mut(&mut id.value).remove("MacOSVariant");
    let file = archive(vec![id.value.clone()], &[]);
    let prepared =
        PreparedRestore::new(Ipsw::open(file.path())?, &device, None, Behavior::Erase, None)?;
    assert!(prepared.recovery.is_none() && prepared.stages[0].is_empty());
    let mut asr = request(true, "SystemImageData");
    asr.as_dictionary_mut().unwrap().insert("DataPort".into(), 12346u64.into());
    let mut attempt = Attempt::new(vec![request(false, "RootTicket"), asr, status(0)], End::Close);
    attempt
        .hardware
        .as_dictionary_mut()
        .unwrap()
        .extend([("ChipID".into(), 0x8012u64.into()), ("BoardID".into(), 0x0au64.into())]);
    let mut attempt = Some(attempt);
    let mut output = Vec::new();
    let trace = Rc::new(RefCell::new(Vec::new()));
    let peer = |info| BootPeer { info, trace: trace.clone() };
    let mut signatures = 0;
    let mut reconnects = Vec::new();
    prepared.start(
        peer(device.clone()),
        net::AssetClient::default(),
        |ecid, mode| {
            assert_eq!(ecid, device.ecid);
            reconnects.push(mode);
            let mut next = device.clone();
            next.mode = mode.unwrap_or(Mode::Dfu);
            Ok(peer(next))
        },
        |request| {
            signatures += 1;
            response(request, &id)
        },
        |info| attempt.take().unwrap().connect(&mut output, info),
    )?;
    assert_eq!(reconnects, [None, Some(Mode::Recovery)]);
    assert_eq!(signatures, 1);
    assert_eq!(&trace.borrow()[..4], &["ibss", "reset", "ibec", "reset"]);
    assert_eq!(trace.borrow().last().unwrap(), "bootx");
    let image = im4p(b"test");
    assert!(
        bytes_on(&output[0], 12346).ends_with(&[image.as_slice(), &Sha1::digest(&image)].concat())
    );
    let capture = Run {
        result: Ok(()),
        output,
        events: Arc::default(),
    };
    let frames = replies(&capture, 0, RESTORED_PORT);
    assert!(wire::optional(&frames[0], &["RestoreOptions", "InstallRecoveryOS"])?.is_none());
    assert_eq!(wire::string(&frames[2], &["MsgType"])?, "ReceivedFinalStatusMsg");
    Ok(())
}

#[test]
fn port_dfu_requires_a_ticket_and_the_expected_soc_after_reset() -> Result<()> {
    let (file, device, _) = fixture(Behavior::Erase, 0);
    let mut prepared =
        PreparedRestore::new(Ipsw::open(file.path())?, &controller(), None, Behavior::Erase, None)?;
    let trace = Rc::new(RefCell::new(Vec::new()));
    let peer = |info| BootPeer { info, trace: trace.clone() };
    let fail = port_dfu::boot_controller(
        &mut prepared.ipsw,
        peer(controller()),
        &prepared.identity,
        |_| Ok(wire::dict([("USBPortController1,Ticket", Value::Data(vec![]))])),
        || panic!("empty controller ticket must stop before upload"),
    );
    assert!(fail.is_err() && trace.borrow().is_empty());
    for mut wrong in [device, controller()] {
        wrong.board_id ^= 1;
        let error = port_dfu::boot_controller(
            &mut prepared.ipsw,
            peer(controller()),
            &prepared.identity,
            |_| Ok(wire::dict([("USBPortController1,Ticket", Value::Data(b"ticket".to_vec()))])),
            || Ok(peer(wrong)),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("USB device changed"), "{error:#}");
        assert_eq!(trace.take(), ["ace3", "reset"]);
    }
    Ok(())
}

#[test]
fn malformed_personalization_stops_each_signing_round_before_the_next_upload() {
    for bad_round in [1, 2] {
        let (file, device, id) = fixture(Behavior::Erase, 0);
        let prepared = PreparedRestore::new(
            Ipsw::open(file.path()).unwrap(),
            &device,
            None,
            Behavior::Erase,
            None,
        )
        .unwrap();
        let trace = Rc::new(RefCell::new(Vec::new()));
        let peer = |info| BootPeer { info, trace: trace.clone() };
        let mut recovery = device.clone();
        recovery.mode = Mode::Recovery;
        recovery.set_nonces("NONC:1021324354657687 SNON:01234567").unwrap();
        let mut round = 0;
        let error = prepared
            .start(
                peer(device),
                net::AssetClient::default(),
                |_, _| Ok(peer(recovery.clone())),
                |request| {
                    round += 1;
                    let mut ticket = response(request, &id)?;
                    if round == bad_round {
                        ticket.as_dictionary_mut().unwrap().insert(
                            "RestoreKernelCache-TBM".into(),
                            wire::dict([("ucon", false.into())]),
                        );
                    }
                    Ok(ticket)
                },
                |_| panic!("unexpected restored connection"),
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("invalid TBM ucon"), "{error:#}");
        assert_eq!(round, bad_round);
        let expected = ["ibss", "reset"];
        assert_eq!(trace.borrow().as_slice(), &expected[..2 * (bad_round - 1)]);
    }
}

#[test]
fn boot_stops_if_another_mac_reappears_at_either_usb_transition() {
    for wrong_stage in [1, 2] {
        let (file, device, id) = fixture(Behavior::Update, 0);
        let prepared = PreparedRestore::new(
            Ipsw::open(file.path()).unwrap(),
            &device,
            None,
            Behavior::Update,
            None,
        )
        .unwrap();
        let trace = Rc::new(RefCell::new(Vec::new()));
        let peer = |info| BootPeer { info, trace: trace.clone() };
        let mut stage = 0;
        let error = prepared
            .start(
                peer(device.clone()),
                net::AssetClient::default(),
                |_, _| {
                    stage += 1;
                    let mut next = device.clone();
                    next.mode = Mode::Recovery;
                    if stage == wrong_stage {
                        next.ecid += 1;
                    }
                    Ok(peer(next))
                },
                |request| response(request, &id),
                |_| panic!("unexpected restored connection"),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("USB hardware identifiers do not match"),
            "{error:#}"
        );
        assert_eq!(stage, wrong_stage);
        assert_eq!(trace.borrow().last().unwrap(), if stage == 1 { "reset" } else { "go" });
    }
}

#[test]
fn invalid_attestation_metadata_is_rejected_during_local_preparation() {
    let (file, device, _) = fixture(Behavior::Erase, 9);
    let error = PreparedRestore::new(
        Ipsw::open(file.path()).unwrap(),
        &device,
        None,
        Behavior::Erase,
        None,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("RestoreAttestationMode"));
}

/// Exercise every primary identity in a local universal Mac IPSW. Build the
/// signing requests with synthetic device fields, without sending anything.
#[test]
#[ignore = "requires ZALIVKA_MAC_IPSW, reads boot components for every Mac"]
fn offline_mac_restore_matrix() -> Result<()> {
    let path = std::env::var_os("ZALIVKA_MAC_IPSW").context("set ZALIVKA_MAC_IPSW")?;
    let mut ipsw = Ipsw::open(std::path::Path::new(&path))?;
    let mut identities = ipsw.identity_summaries().collect::<Result<Vec<_>>>()?;
    let primary_count = identities.iter().filter(|s| s.macos_variant.is_some()).count();
    crate::ipsw::IdentitySummary::retain_restore_targets(&mut identities);
    let mut tested = 0;
    let mut controllers = 0;
    let mut companions = std::collections::BTreeSet::new();
    for summary in identities.into_iter().filter(|s| s.macos_variant.is_some()) {
        let mut device = DeviceInfo::parse(
            &format!(
                "CPID:{:04x} BDID:{:02x} ECID:000123456789abcd CPFM:03",
                summary.chip_id, summary.board_id
            ),
            Mode::Dfu,
        )?;
        device.set_nonces("NONC:0011223344556677 SNON:8899aabb")?;
        let behavior = ipsw.identity(summary.index)?.behavior()?;
        let mut id = ipsw.select_behavior(&device, None, behavior)?;
        assert_eq!(id.index, summary.index);
        let device = id.device_parameters(&device)?;
        preflight(&mut ipsw, &mut id)
            .with_context(|| format!("checking {} #{}", summary.device_class, id.index))?;
        if id.manifest()?.contains_key("USBPortController1,USBFirmware") {
            let chip = wire::number_at(&id.value, &["USBPortController1,ChipID"])?;
            let board = wire::number_at(&id.value, &["USBPortController1,BoardID"])?;
            let controller = DeviceInfo::parse(
                &format!("ECID:2A CPID:{chip:X} BDID:{board:X} CPFM:03 PREV:20"),
                Mode::PortDfu,
            )?;
            assert_eq!(controller.hardware_ids(), device.hardware_ids());
            check_port_dfu(&mut ipsw, &controller, &id).with_context(|| {
                format!("checking {} Port DFU revision 0x20", summary.device_class)
            })?;
            controllers += 1;
        }
        let recovery = ipsw.validated_recovery(&id)?.context("missing recoveryOS")?;
        companions.insert(recovery.index);
        for request in
            [tss::request(&device, &id)?, recovery_ticket_request(&id, &device, &recovery)?]
        {
            assert_eq!(number_field(&request, &["ApECID"]), device.ecid);
            assert_eq!(data_field(&request, &["ApNonce"]), device.ap_nonce);
        }
        tested += 1;
        eprintln!("{} #{} {:?} -> #{}", summary.device_class, id.index, behavior, recovery.index);
    }
    ensure!(tested != 0, "no primary macOS identities");
    assert_eq!(tested, primary_count);
    eprintln!(
        "Verified {tested} Mac restore identities, {controllers} Port DFU paths and {} recoveryOS identities",
        companions.len()
    );
    Ok(())
}
