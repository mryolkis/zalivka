//! iBoot preparation and the explicitly requested RAM-only boot-state probe.
use super::{RestoreStage, SignedIdentity, options::boot_arguments};
use crate::{
    device::{DeviceInfo, Mode},
    dfu, img4,
    ipsw::{Behavior, Identity, Ipsw, iboot_stage},
    tss,
    usb::{RecoveryTransport, RecoveryUsb},
};
use anyhow::{Context, Result, ensure};
use plist::Value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum IBootStep {
    Component(String),
    Command(&'static str),
}

/// Read the identity from the handle that will actually receive this stage.
pub(super) trait BootUsb: RecoveryTransport {
    fn info(&self) -> &DeviceInfo;
}

impl BootUsb for RecoveryUsb {
    fn info(&self) -> &DeviceInfo {
        &self.info
    }
}

/// MobileDevice's stage preparation: ANS, parameters, iBootData, DCP, remainder.
/// These are full restore stages, not the separate ApBootstrapOnly operation.
pub(super) fn iboot_stages(id: &Identity) -> Result<[Vec<IBootStep>; 2]> {
    use IBootStep::{Command, Component};

    let mut firmware = [Vec::new(), Vec::new()];
    let mut priority = std::collections::HashMap::new();
    for (name, entry) in id.manifest()? {
        let name = name.as_str();
        let tag = id.entry_type(name, entry)?;
        let stage = iboot_stage(name, entry, tag)?;
        if let Some(tag) = tag
            && matches!(&tag, b"rans" | b"ibdt" | b"rdcp" | b"rlgo")
        {
            ensure!(
                priority.insert(tag, (name, stage)).is_none(),
                "ambiguous Img4PayloadType {tag:?}"
            );
            if &tag != b"rlgo" {
                continue;
            }
        }
        if let Some(stage) = stage {
            firmware[stage].push(name);
        }
    }

    let macos = id.is_macos()?;
    let args = boot_arguments(id)?;
    let mut stages = [Vec::new(), Vec::new()];
    for (index, components) in firmware.into_iter().enumerate() {
        if index == 0 && !macos {
            continue;
        }
        let for_stage = |tag: &[u8; 4]| {
            let &(name, stage) = priority.get(tag)?;
            (stage == Some(index)).then_some(name)
        };
        let ans = for_stage(b"rans");
        let data = for_stage(b"ibdt");
        let dcp = for_stage(b"rdcp");
        let logo = |steps: &mut Vec<IBootStep>| {
            if let Some(&(name, _)) = priority.get(b"rlgo") {
                steps.extend([
                    Component(name.into()),
                    Command("setpicture 4"),
                    Command("bgcolor 0 0 0"),
                ]);
            }
        };
        let load = |name: &str| [Component(name.into()), Command("firmware")];
        let steps = &mut stages[index];
        // Without DCP in stage two, graphics are ready before the other uploads.
        if index == 1 && dcp.is_none() {
            logo(steps);
        }
        steps.extend(ans.into_iter().flat_map(load));
        steps.extend([Command("setenv auto-boot false"), Command("saveenv"), Command(args)]);
        steps.extend(data.into_iter().chain(dcp).flat_map(load));
        if dcp.is_some() {
            logo(steps);
        }
        steps.extend(components.into_iter().flat_map(load));
    }
    Ok(stages)
}

/// Query iBoot's environment, optionally loading only a signed iBSS into RAM.
/// No local policy, firmware, setenv/saveenv, kernel or StartRestore is sent.
pub fn probe_boot_state(path: &Path, ecid: u64, load_ibss: bool) -> Result<serde_json::Value> {
    let mut usb = RecoveryUsb::open(ecid)?;
    let original_mode = usb.info.mode;
    ensure!(
        original_mode != Mode::PortDfu,
        "Port DFU requires controller recovery before an iBoot RAM probe; use restore or revive to prepare the controller"
    );
    if original_mode == Mode::Dfu {
        ensure!(
            load_ibss,
            "reading boot state from DFU requires --load-ibss (loads a signed bootloader into RAM)"
        );
        #[cfg(windows)]
        usb.check_reset_access()?;
        let mut ipsw = Ipsw::open(path)?;
        let mut identity = ipsw.select_behavior(&usb.info, None, Behavior::Update)?;
        usb.info = identity.device_parameters(&usb.info)?;
        ensure!(identity.is_macos()?, "RAM boot-state probe supports Apple silicon Macs only");
        ipsw.resolve_types(&mut identity)?;
        let name = identity.require_component_type(b"ibss")?;
        let component = ipsw.verify_boot_component(&identity, name)?;
        let ticket = tss::send_for_identity(&tss::request(&usb.info, &identity)?, &identity)
            .context("personalizing diagnostic iBSS")?;
        let bytes = img4::personalize_component(name, component.into(), &ticket, &identity.value)?;
        crate::log!(Debug, "boot", "iBSS in RAM: {} B", bytes.len());
        usb = boot_ibss(usb, &bytes, Some(Mode::Recovery), wait_recovery)?;
    }
    let mut variables = serde_json::Map::new();
    for name in [
        "auto-boot",
        "auto-boot-once",
        "bootdelay",
        "boot-image",
        "iboot1-precommitted",
        "anid",
        "is-tethered",
        "darkboot",
        "idle-off",
        "BootPreference",
        "disable-boot-breadcrumbs",
        "recovery-reason",
        "preserve-debuggability",
        "upgrade-retry",
        "boot-command",
        "one-time-boot-command",
        "recovery-boot-mode",
        "iboot-failure-reason",
        "iboot-failure-reason-str",
        "iboot-failure-volume",
        "boot-fail-count",
        "boot-breadcrumbs",
        "failboot-breadcrumbs",
        "recovery-breadcrumbs",
        "boot-picker-bringup-reason",
        "boot-volume",
        "alt-boot-volume",
        "upgrade-boot-volume",
        "update-volume",
        "upgrade-fallback-boot-command",
        "apfs-preboot-uuid",
        "panicmedic-timestamps",
        "restore-outcome",
        "restore-step-ids",
        "restore-step-names",
        "restore-step-results",
        "restore-step-warnings",
        "restore-step-error",
        "restore-step-domains",
        "restore-step-codes",
        "restore-step-uptime",
        "ota-outcome",
        "usbcfwflasherResult",
        "boot-stage",
        "build-version",
        "build-style",
        "boot-args",
    ] {
        crate::log!(Debug, "boot:env", "getenv {name}");
        let value = match dfu::getenv(&mut usb, name) {
            Ok(value) => serde_json::json!({"value": value}),
            Err(error) => serde_json::json!({"error": format!("{error:#}")}),
        };
        variables.insert(name.into(), value);
    }
    Ok(serde_json::json!({
        "ecid": format!("{ecid:016x}"), "initial_mode": original_mode,
        "mode": usb.info.mode, "chip_id": usb.info.chip_id, "board_id": usb.info.board_id,
        "ibss_loaded_into_ram": original_mode == Mode::Dfu,
        "variables": variables,
        "note": "Values are reported by the current in-memory iBoot stage. Empty replies may mean unset or unavailable; they do not confirm a healthy boot configuration. No firmware-install, setenv/saveenv, kernel boot or StartRestore commands were sent."
    }))
}

impl SignedIdentity {
    fn send_component(
        &self,
        ipsw: &mut Ipsw,
        usb: &mut impl BootUsb,
        name: &str,
        ticket: &Value,
    ) -> Result<()> {
        let bytes = ipsw.personalized(&self.identity, name, ticket)?;
        crate::log!(Debug, "boot", "Sending {name}: {} B", bytes.len());
        dfu::upload(usb, usb.info().mode, &bytes, true).with_context(|| format!("uploading {name}"))
    }

    fn send_boot_object(
        &self,
        ipsw: &mut Ipsw,
        usb: &mut impl BootUsb,
        tag: &[u8; 4],
    ) -> Result<()> {
        let name = self.identity.require_component_type(tag)?;
        self.send_component(ipsw, usb, name, &self.ticket)
    }

    // Errors before bootx stop immediately. A bootx USB error must be resolved
    // by checking the restore service's identity after closing iBoot USB.
    pub(super) fn boot<U: BootUsb>(
        &mut self,
        ipsw: &mut Ipsw,
        usb: U,
        stages: &[Vec<IBootStep>; 2],
        mut reconnect: impl FnMut(u64, Option<Mode>) -> Result<U>,
        mut send: impl FnMut(&Value) -> Result<Value>,
    ) -> Result<(DeviceInfo, Option<anyhow::Error>)> {
        let mut device = self.identity.device_parameters(usb.info())?;
        let macos = self.identity.is_macos()?;
        ensure!(device.mode == Mode::Dfu, "restore must start in ROM DFU mode");
        let mut usb = {
            RestoreStage("Loading the first bootloader (iBSS)").emit();
            let name = self.identity.require_component_type(b"ibss")?;
            let bytes = ipsw.personalized(&self.identity, name, &self.ticket)?;
            crate::log!(Debug, "boot", "Sending {name}: {} B", bytes.len());
            boot_ibss(usb, &bytes, macos.then_some(Mode::Recovery), &mut reconnect)?
        };
        let ibss = self.identity.device_parameters(usb.info())?;
        if ibss.ap_nonce != device.ap_nonce || ibss.sep_nonce != device.sep_nonce {
            RestoreStage("Requesting firmware signatures from Apple").emit();
            crate::log!(Info, "boot", "Refreshing signatures after iBSS");
            device = ibss;
            self.ticket = tss::issue(
                &tss::request(&device, &self.identity)?,
                Some(&self.identity),
                &mut send,
            )
            .context("personalizing restore firmware after iBSS nonce change")?;
        }
        RestoreStage("Preparing the second bootloader (iBEC)").emit();
        if macos {
            ensure!(
                usb.info().mode == Mode::Recovery,
                "Apple Silicon iBSS did not expose the iBoot recovery transport"
            );
            let local = tss::issue(
                &tss::local_policy_request(&device, tss::ticket(&self.ticket)?, None)?,
                None,
                &mut send,
            )
            .context("personalizing initial Ap,LocalPolicy for iBoot")?;
            self.send_component(ipsw, &mut usb, "Ap,LocalPolicy", &local)?;
            dfu::command(&mut usb, "lpolrestore", false)?;
            self.send_iboot_firmware(ipsw, &mut usb, true, &stages[0])?;
        }
        self.send_boot_object(ipsw, &mut usb, b"ibec")?;
        if usb.info().mode == Mode::Recovery {
            dfu::command(&mut usb, "go", true)?;
        }
        drop(usb);
        RestoreStage("Waiting for the Mac in Recovery mode").emit();
        let mut usb = reconnect(device.ecid, Some(Mode::Recovery))?;
        ensure!(usb.info().mode == Mode::Recovery, "iBEC did not expose Recovery mode");
        let ibec = self.identity.device_parameters(usb.info())?;
        validate_reconnected_device(&device, &ibec)
            .context("hardware identity changed after iBEC")?;
        RestoreStage("Loading the restore environment").emit();
        self.send_iboot_firmware(ipsw, &mut usb, false, &stages[1])?;
        self.send_boot_object(ipsw, &mut usb, b"rdsk")?;
        dfu::command(&mut usb, "ramdisk", false)?;
        std::thread::sleep(Duration::from_secs(2));
        self.send_boot_object(ipsw, &mut usb, b"rdtr")?;
        dfu::command(&mut usb, "devicetree", false)?;
        if let Some(name) = self.identity.component_by_type(b"rsep")? {
            self.send_component(ipsw, &mut usb, name, &self.ticket)?;
            dfu::command(&mut usb, "rsepfirmware", false)?;
        }
        self.send_boot_object(ipsw, &mut usb, b"rkrn")?;
        Ok((device, dfu::boot_kernel(&mut usb).err()))
    }

    fn send_iboot_firmware(
        &self,
        ipsw: &mut Ipsw,
        usb: &mut impl BootUsb,
        stage1: bool,
        steps: &[IBootStep],
    ) -> Result<()> {
        crate::log!(Info, "boot", "Preparing bootloader: stage {}", if stage1 { 1 } else { 2 });
        if !stage1 {
            for name in [
                "build-version",
                "build-style",
                "boot-stage",
                "recovery-reason",
                "iboot-failure-reason",
                "iboot-failure-reason-str",
                "boot-breadcrumbs",
                "failboot-breadcrumbs",
            ] {
                match dfu::getenv(usb, name) {
                    Ok(value) if !value.is_empty() => {
                        crate::log!(Debug, "boot:env", "{name}={value:?}")
                    }
                    Ok(_) => crate::log!(Debug, "boot:env", "{name}: unset or unavailable"),
                    Err(error) => crate::log!(
                        Debug,
                        "boot:env",
                        "Reading {name}: {error:#}; continuing boot preparation"
                    ),
                }
            }
        }
        for step in steps {
            match step {
                IBootStep::Component(name) => {
                    self.send_component(ipsw, usb, name, &self.ticket)?;
                }
                IBootStep::Command(command) => {
                    crate::log!(Debug, "boot:cmd", "{command}");
                    dfu::command(usb, command, false)?;
                }
            }
        }
        Ok(())
    }
}

/// Both diagnostic and restore boots retire the DFU handle before reconnecting.
/// A reset error alone never proves that the expected device reached iBSS.
fn boot_ibss<U: BootUsb>(
    mut usb: U,
    bytes: &[u8],
    mode: Option<Mode>,
    reconnect: impl FnOnce(u64, Option<Mode>) -> Result<U>,
) -> Result<U> {
    let expected = usb.info().clone();
    let upload = dfu::upload(&mut usb, Mode::Dfu, bytes, true).context("uploading iBSS");
    drop(usb);
    let usb = reconnect_after_ibss(upload, mode, |mode| reconnect(expected.ecid, mode))?;
    validate_reconnected_device(&expected, usb.info())
        .context("hardware identity changed after iBSS")?;
    Ok(usb)
}

pub(super) fn validate_reconnected_device(
    expected: &DeviceInfo,
    actual: &DeviceInfo,
) -> Result<()> {
    ensure!(
        expected.ecid == actual.ecid
            && expected.chip_id == actual.chip_id
            && expected.board_id == actual.board_id,
        "USB hardware identifiers do not match"
    );
    ensure!(
        expected
            .security_domain
            .zip(actual.security_domain)
            .is_none_or(|(expected, actual)| expected == actual)
            && expected.chip_fuse_mode == actual.chip_fuse_mode,
        "USB security domain or fuse mode changed"
    );
    Ok(())
}

pub(super) fn reconnect_after_ibss<T>(
    upload: Result<()>,
    mode: Option<Mode>,
    reconnect: impl FnOnce(Option<Mode>) -> Result<T>,
) -> Result<T> {
    match upload {
        Ok(()) => reconnect(mode),
        Err(reset_error) if reset_error.is::<dfu::ResetFailure>() => {
            crate::log!(Debug, "boot", "USB reset: {reset_error:#}");
            // A reset can remove its own USB handle before Windows reports its
            // completion. Only a working Recovery connection proves the transition;
            // absence or the old DFU device must not count as success.
            match reconnect(Some(Mode::Recovery)) {
                Ok(usb) => {
                    crate::log!(Debug, "boot", "Recovery connected");
                    Ok(usb)
                }
                Err(error) => Err(reset_error.context(format!(
                    "Recovery not confirmed after iBSS ({error:#}); re-enter DFU before retrying"
                ))),
            }
        }
        Err(error) => Err(error),
    }
}

pub(super) fn wait_recovery(ecid: u64, mode: Option<Mode>) -> Result<RecoveryUsb> {
    let mut events = crate::usb::DeviceEvents::new();
    // Preserve the settling delay so the previous boot stage is not reopened.
    std::thread::sleep(Duration::from_secs(1));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut error;
    loop {
        error = match RecoveryUsb::open(ecid) {
            Ok(usb) if mode.is_none_or(|m| usb.info.mode == m) => return Ok(usb),
            Ok(_) => anyhow::anyhow!("device is in an unexpected mode"),
            Err(e) => e,
        };
        if Instant::now() >= deadline {
            return Err(error.context("device did not reconnect after boot stage"));
        }
        let timeout =
            Duration::from_millis(500).min(deadline.saturating_duration_since(Instant::now()));
        events.wait(timeout);
    }
}
