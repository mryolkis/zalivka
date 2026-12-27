//! Native operations shared by the terminal and desktop interface.
use crate::{
    catalog, drivers,
    ipsw::{Behavior, Ipsw, Verification},
    net, progress, restore, usb,
};
use anyhow::{Result, ensure};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, clap::Args)]
#[group(skip)]
pub struct Restore {
    /// Local IPSW; omitted to automatically download the current compatible image.
    pub ipsw: Option<PathBuf>,
    /// Firmware cache for automatic downloads.
    #[arg(long, conflicts_with = "ipsw")]
    pub firmware_dir: Option<PathBuf>,
    #[arg(skip)]
    pub release: Option<catalog::Release>,
    #[arg(long, value_parser = crate::device::parse_ecid)]
    pub ecid: u64,
    #[arg(long)]
    pub identity: Option<usize>,
    /// Record restored's plist messages as JSON lines (new file only).
    #[arg(long)]
    pub transcript: Option<PathBuf>,
    /// Apple host-to-bearer-token plist for WKMS authorization.
    #[arg(long)]
    pub authorization_tokens: Option<PathBuf>,
    /// Raw DAWTKN data obtained from an authorized AppleConnect session.
    #[arg(long)]
    pub apple_connect_data: Option<PathBuf>,
}

impl Restore {
    pub fn run(self, behavior: Behavior) -> Result<()> {
        #[cfg(windows)]
        drivers::check_host()?;
        let assets = net::AssetClient::from_files(
            self.authorization_tokens.as_deref(),
            self.apple_connect_data.as_deref(),
        )?;
        let ipsw = if let Some(path) = self.ipsw {
            progress::Event::RestoreStage("Reading IPSW metadata").emit();
            Ipsw::open(&path)?
        } else {
            progress::Event::RestoreStage("Preparing compatible firmware").emit();
            let device = usb::RecoveryUsb::open(self.ecid)?.info;
            ensure!(device.mode.can_restore(), "enter DFU before restoring");
            let directory = self.firmware_dir.map_or_else(catalog::cache_directory, Ok)?;
            catalog::obtain(&device, &directory, self.identity, behavior, self.release.as_ref())?
        };
        restore::run(ipsw, self.ecid, self.identity, self.transcript.as_deref(), behavior, assets)?;
        crate::log!(
            Info,
            "restore",
            "{} complete",
            match behavior {
                Behavior::Erase => "Restore",
                Behavior::Update => "Revive",
            }
        );
        progress::Event::RestoreCompleted.emit();
        Ok(())
    }
}

pub fn verify_with_options(
    path: &Path,
    checksum: Option<&str>,
    options: &crate::aea::Options,
) -> Result<Verification> {
    crate::log!(Info, "ipsw", "Verifying archive: {}", path.display());
    let checksum = checksum.map(crate::device::decode_hex).transpose()?;
    let mut ipsw = if let Some(checksum) = &checksum {
        let file = net::verified_file(path, checksum)?;
        Ipsw::from_file(path, file)?
    } else {
        Ipsw::open(path)?
    };
    let mut report = ipsw.verify_all_with_options(options)?;
    report.archive_checksum_verified = checksum.is_some();
    report.archive_checksum = checksum.map(|bytes| base16ct::lower::encode_string(&bytes));
    crate::log!(
        Info,
        "ipsw",
        "Verified: {} files, {} manifest digests",
        report.entries,
        report.manifest_digests
    );
    let unchecked_aea = report.unchecked_aea_files();
    if unchecked_aea > 0 {
        crate::log!(Warning, "ipsw", "AEA content checks skipped: {unchecked_aea}");
    }
    let incomplete_im4m = report.incomplete_im4m();
    if incomplete_im4m > 0 {
        crate::log!(
            Warning,
            "ipsw",
            "IM4M tickets with incomplete digest checks: {incomplete_im4m}"
        );
    }
    let crc_only = report.crc_only_files();
    crate::log!(
        Info,
        "ipsw",
        "Coverage: CRC-only={crc_only}; IM4M={}",
        report.im4m_manifests.len()
    );
    crate::log!(Info, "ipsw", "Apple ticket signatures not authenticated");
    for file in &report.files {
        progress::check_cancelled()?;
        for reason in &file.skipped_checks {
            crate::log!(Debug, "ipsw:coverage", "{}: {reason}", file.path);
        }
    }
    progress::check_cancelled()?;
    Ok(report)
}

pub fn fetch(
    ecid: u64,
    directory: Option<&Path>,
    release: Option<&catalog::Release>,
) -> Result<PathBuf> {
    let device = usb::RecoveryUsb::open(ecid)?.info;
    let directory = directory
        .map(Path::to_path_buf)
        .map_or_else(catalog::cache_directory, Ok)?;
    let path = catalog::fetch(&device, &directory, release)?;
    crate::log!(Info, "firmware", "Saved: {}", path.display());
    Ok(path)
}

pub fn doctor() -> Result<Vec<drivers::UsbDiagnostic>> {
    if let Some(host) = drivers::host_status()? {
        crate::log!(Debug, "drivers:status", "{}", serde_json::to_string(&host)?);
        crate::log!(
            Info,
            "drivers",
            "Drivers: USB={}; KIS/RSM={}; Apple service running={}",
            host.apple_driver_installed,
            host.apple_kis_driver_installed,
            host.apple_service_running
        );
        if let Some(reason) = host.blocking_reason() {
            crate::log!(Warning, "drivers", "{reason}");
        }
    }
    let devices = drivers::doctor()?;
    if devices.is_empty() {
        crate::log!(Info, "usb", "No Apple DFU or Recovery devices found");
    }
    for device in &devices {
        if device.accessible {
            crate::log!(Info, "usb", "{}: accessible", device.product_id);
        } else {
            crate::log!(
                Warning,
                "usb",
                "{}: {}",
                device.product_id,
                device.error.as_deref().unwrap_or("unavailable")
            );
        }
    }
    Ok(devices)
}
