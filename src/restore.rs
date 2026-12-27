//! Firmware preparation and shared context for the restore service.
mod attestation;
mod boot;
mod connection;
mod data;
mod data_type;
mod diagnostics;
mod events;
mod file_data;
mod images;
mod keys;
mod options;
mod port_dfu;
mod recovery;
mod requests;
mod session;

pub use boot::{IBootStep, probe_boot_state};
pub use connection::query_value;
pub use diagnostics::collect_logs;
pub use images::cpio_header;
pub use options::{boot_arguments, options, supported_data_types};
pub use port_dfu::check_port_dfu;
pub use requests::AsyncRequests;
pub use session::validate_final_status;

use crate::{
    device::{DeviceInfo, Mode},
    ipsw::{Behavior, Identity, Ipsw},
    net,
    progress::Event::RestoreStage,
    tss,
    usb::RecoveryUsb,
    wire,
};
use anyhow::{Context, Result, ensure};
use plist::Value;
use std::{fs::File, path::Path, sync::Arc};

pub const RESTORED_PORT: u16 = 62078;
const DATA_PORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// An identity and the signing response used to personalize its components.
pub struct SignedIdentity {
    pub identity: Identity,
    pub ticket: Value,
}

/// Final signing responses and device metadata. Created after iBoot has
/// refreshed its nonces, then shared without cloning identities per request.
pub struct RestoreContext {
    pub restore: SignedIdentity,
    pub recovery: Option<SignedIdentity>,
    pub device: DeviceInfo,
    pub assets: net::AssetClient,
}

/// The main restored channel owns a ZIP cursor. Concurrent requests open
/// independent readers and share the same immutable restore context.
pub struct RestoreSession {
    pub ipsw: Ipsw,
    pub context: Arc<RestoreContext>,
}

/// Validate the available IPSW metadata and build the exact iBoot firmware stages.
/// This is shared by the offline plan and the restore path, before any upload.
pub fn preflight(ipsw: &mut Ipsw, identity: &mut Identity) -> Result<[Vec<IBootStep>; 2]> {
    ipsw.validate_identity(identity)?;
    attestation::Attestation::level(identity)?;
    let mut components = std::collections::BTreeSet::new();
    for tag in [b"ibss", b"ibec", b"rdsk", b"rdtr", b"rkrn"] {
        components.insert(identity.require_component_type(tag)?);
    }
    options(identity)?;
    let stages = boot::iboot_stages(identity)?;
    for step in stages.iter().flatten() {
        if let IBootStep::Component(name) = step {
            components.insert(name.as_str());
        }
    }
    if let Some(name) = identity.component_by_type(b"rsep")? {
        components.insert(name);
    }
    ipsw.verify_boot_components(identity, components)?;
    Ok(stages)
}

fn recovery_ticket_request(
    restore: &Identity,
    device: &DeviceInfo,
    recovery: &Identity,
) -> Result<Value> {
    if restore.is_macos()? {
        tss::recovery_request(device, recovery)
    } else {
        tss::request(device, recovery)
    }
}

pub(crate) fn run(
    ipsw: Ipsw,
    ecid: u64,
    identity_index: Option<usize>,
    transcript: Option<&Path>,
    behavior: Behavior,
    assets: net::AssetClient,
) -> Result<()> {
    // The catalog/download phase can outlive a change in host driver/service state.
    #[cfg(windows)]
    crate::drivers::check_host()?;
    RestoreStage("Checking the Mac in DFU mode").emit();
    let mut usb = RecoveryUsb::open(ecid)?;
    ensure!(usb.info.mode.can_restore(), "enter DFU before restoring");
    #[cfg(windows)]
    usb.check_reset_access()?;
    let mut prepared = PreparedRestore::new(ipsw, &usb.info, identity_index, behavior, transcript)?;
    if usb.info.mode == Mode::PortDfu {
        RestoreStage("Preparing the USB port controller").emit();
        usb = port_dfu::boot(&mut prepared.ipsw, usb, &prepared.identity)?;
        #[cfg(windows)]
        usb.check_reset_access()?;
    }
    prepared.start(usb, assets, boot::wait_recovery, tss::send_raw, connection::wait_restored)
}

/// All local preparation, including both filesystem images and the transcript,
/// must succeed before a Port DFU or SoC transfer can start.
struct PreparedRestore {
    ipsw: Ipsw,
    identity: Identity,
    recovery: Option<Identity>,
    stages: [Vec<IBootStep>; 2],
    log: Option<File>,
    diagnostics: diagnostics::Diagnostics,
}

impl PreparedRestore {
    fn new(
        mut ipsw: Ipsw,
        device: &DeviceInfo,
        index: Option<usize>,
        behavior: Behavior,
        transcript: Option<&Path>,
    ) -> Result<Self> {
        crate::log!(Info, "ipsw", "Preparing firmware: {}", ipsw.path().display());
        let mut identity = ipsw.select_behavior(device, index, behavior)?;
        if device.mode == Mode::Dfu {
            identity.device_parameters(device)?;
        }
        RestoreStage("Checking boot components").emit();
        let stages = preflight(&mut ipsw, &mut identity)?;
        let recovery = ipsw.validated_recovery(&identity)?;
        RestoreStage("Preparing OS and recoveryOS images").emit();
        ipsw.prepare_filesystems(&identity, recovery.as_ref())?;
        let log = transcript.map(crate::storage::create_output).transpose()?;
        let diagnostics = diagnostics::Diagnostics::new(
            transcript.map(|path| path.with_extension("diagnostics")),
        );
        Ok(Self {
            ipsw,
            identity,
            recovery,
            stages,
            log,
            diagnostics,
        })
    }

    fn start<U: boot::BootUsb>(
        self,
        usb: U,
        assets: net::AssetClient,
        reconnect: impl FnMut(u64, Option<Mode>) -> Result<U>,
        mut send: impl FnMut(&Value) -> Result<Value>,
        connect: impl FnMut(&DeviceInfo) -> Result<(crate::mux::Session, crate::mux::MuxStream, u64)>,
    ) -> Result<()> {
        let Self {
            mut ipsw,
            identity,
            recovery,
            stages,
            log,
            mut diagnostics,
        } = self;
        // SoC identity and ticket must use its own ECID, nonces and fuses.
        ensure!(usb.info().mode == Mode::Dfu, "restore must start in ROM DFU mode");
        let device = identity.device_parameters(usb.info())?;
        let ecid = device.ecid;
        if let Some(id) = &recovery {
            // Validate before iBSS. Rebuild with the post-boot nonces for signing.
            recovery_ticket_request(&identity, &device, id)?;
        }
        crate::log!(
            Info,
            "restore",
            "Signing {}; ECID={ecid:016x}",
            wire::string(&identity.value, &["Info", "DeviceClass"])?
        );
        RestoreStage("Requesting firmware signatures from Apple").emit();
        let ticket = tss::issue(&tss::request(&device, &identity)?, Some(&identity), &mut send)
            .context("personalizing restore firmware")?;
        // BAA measures the manifest used to boot iBSS. A later nonce change can
        // replace the restore ticket, so retain the bootstrap measurement now.
        let attestation = attestation::Attestation::new(&identity, &device, &ticket)?;
        diagnostics.capture_boot(&device, &identity, &stages)?;
        let mut restore = SignedIdentity { identity, ticket };
        let (device, bootx_error) = restore
            .boot(&mut ipsw, usb, &stages, reconnect, &mut send)
            .inspect_err(|error| diagnostics.failure(error, None))?;
        let recovery = recovery
            .map(|identity| -> Result<SignedIdentity> {
                RestoreStage("Requesting the recoveryOS signature from Apple").emit();
                let request = recovery_ticket_request(&restore.identity, &device, &identity)?;
                let ticket = tss::issue(&request, Some(&identity), &mut send)
                    .context("personalizing RecoveryOS root ticket")?;
                Ok(SignedIdentity { identity, ticket })
            })
            .transpose()?;
        let mut state = RestoreSession {
            ipsw,
            context: Arc::new(RestoreContext { restore, recovery, device, assets }),
        };
        session::run(&mut state, bootx_error, log, diagnostics, attestation, connect)
    }
}

#[cfg(test)]
#[path = "../tests/unit/restore.rs"]
mod tests;
