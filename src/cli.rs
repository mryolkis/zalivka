use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::{Path, PathBuf};
use zalivka::{
    aea,
    device::{DeviceInfo, Mode, parse_ecid, parse_pid},
    drivers,
    ipsw::{Behavior, FileVerification, FirmwareInfo, IdentitySummary, Ipsw},
    net, operations, restore, tss, usb,
};

#[derive(Parser)]
#[command(
    version = zalivka::VERSION,
    about = "Native Rust Mac DFU tools (experimental restore engine)"
)]
enum Command {
    #[cfg(feature = "gui")]
    /// Open the native desktop interface.
    Gui,
    /// Diagnose USB access, installed drivers and interface claim errors.
    Doctor,
    #[cfg(target_os = "macos")]
    /// Reboot the Apple silicon Mac connected to the host DFU port into DFU.
    EnterDfu,
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    EnterDfuHelper {
        #[arg(long)]
        prompt: Option<String>,
    },
    /// Export or install host USB driver configuration.
    #[command(subcommand)]
    Drivers(DriverCommand),
    /// List Apple devices currently in DFU or recovery mode.
    Detect {
        #[arg(long)]
        json: bool,
    },
    /// Read panic, USB and restore logs from an already running restore environment.
    RestoreLogs {
        #[arg(long, value_parser = parse_ecid)]
        ecid: u64,
        /// New directory for diagnostic plists; existing directories are never overwritten.
        #[arg(long)]
        output: PathBuf,
    },
    /// Read iBoot variables; DFU optionally loads a signed iBSS into RAM, without starting restore.
    BootState {
        ipsw: PathBuf,
        #[arg(long, value_parser = parse_ecid)]
        ecid: u64,
        /// Allow loading iBSS into RAM and its USB reset when starting in DFU.
        #[arg(long)]
        load_ibss: bool,
    },
    /// Inspect a local Mac IPSW without opening a USB device.
    Inspect {
        ipsw: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check ZIP streams, manifest digests, embedded IM4M measurements and AEA integrity.
    Verify {
        ipsw: PathBuf,
        /// Trusted complete archive SHA-1 (Apple catalog) or SHA-256, in hex.
        #[arg(long)]
        checksum: Option<String>,
        /// AEA profile 1 archive key (32 bytes in hex).
        #[arg(long, conflicts_with = "aea_private_key")]
        aea_key: Option<String>,
        /// PKCS#8 PEM key for the archive's public FCS metadata.
        #[arg(long)]
        aea_private_key: Option<PathBuf>,
        /// Allow fetching public FCS keys from Apple; offline by default.
        #[arg(long)]
        online: bool,
    },
    /// Validate restore components without uploading firmware or contacting Apple.
    Plan {
        ipsw: PathBuf,
        /// Hexadecimal ECID of a connected DFU device.
        #[arg(long, value_parser = parse_ecid, conflicts_with = "identity", required_unless_present = "identity")]
        ecid: Option<u64>,
        /// Offline plan for an explicit identity. Does not check hardware compatibility.
        #[arg(long, required_unless_present = "ecid")]
        identity: Option<usize>,
        /// Validate an Upgrade identity for the Revive path.
        #[arg(long)]
        revive: bool,
        /// Stream the selected OS and declared recoveryOS images, checking CRCs and applicable digests.
        #[arg(long)]
        check_filesystems: bool,
        /// Local 32-byte AEA key in hex for the selected filesystem images.
        #[arg(
            long,
            requires = "check_filesystems",
            conflicts_with = "aea_private_key"
        )]
        aea_key: Option<String>,
        /// Local PKCS#8 PEM key for public FCS images. Planning stays offline.
        #[arg(long, requires = "check_filesystems")]
        aea_private_key: Option<PathBuf>,
    },
    /// Write an Apple TSS request plist for the connected DFU device; no firmware upload.
    TssRequest {
        ipsw: PathBuf,
        #[arg(long, value_parser = parse_ecid)]
        ecid: u64,
        #[arg(long)]
        identity: Option<usize>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Download an IPSW from an Apple HTTPS URL and verify its SHA-256.
    Download {
        url: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        sha256: String,
    },
    /// Fetch Apple's current IPSW for a connected Mac and check the catalog checksum, including cache hits.
    Fetch {
        #[arg(long, value_parser = parse_ecid)]
        ecid: u64,
        /// Directory for verified firmware; defaults to the user's cache directory.
        #[arg(long)]
        firmware_dir: Option<PathBuf>,
    },
    /// Experimental erase restore.
    Restore {
        #[command(flatten)]
        args: operations::Restore,
        /// Acknowledge that restore erases the target Mac.
        #[arg(long, required = true)]
        erase: bool,
    },
    /// Experimental firmware/recovery update using an Upgrade identity; never falls back to erase.
    Revive(operations::Restore),
}

#[derive(Subcommand)]
enum DriverCommand {
    /// Check Apple USB drivers and the Apple service.
    Status,
    /// Install missing Apple USB drivers and stop AMDS (Windows UAC).
    Prepare,
    /// Reset Apple DFU / Recovery / Restore device records and reinstall the USB driver (Windows UAC).
    Reset,
    /// Export a targeted WinUSB INF source and Linux udev rule; does not install.
    Export {
        directory: PathBuf,
        #[arg(long, value_parser = parse_pid)]
        pid: u16,
        #[arg(long)]
        interface: Option<u8>,
    },
    /// Install a signed WinUSB INF/CAT package using Windows' driver installer.
    Install { inf: PathBuf },
    /// Install the bundled udev rule and reload rules (Linux, requires root).
    InstallUdev,
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    write_json(std::io::stdout().lock(), value)
}

pub(super) fn write_json(writer: impl std::io::Write, value: &impl serde::Serialize) -> Result<()> {
    use std::io::Write;
    let mut out = std::io::BufWriter::new(writer);
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

pub(super) fn run() -> Result<()> {
    #[cfg(feature = "gui")]
    if std::env::args_os().len() == 1 {
        crate::gui::run();
        return Ok(());
    }
    #[cfg(all(windows, feature = "gui"))]
    zalivka::platform::attach_parent_console();
    match Command::parse() {
        Command::RestoreLogs { ecid, output } => {
            restore::collect_logs(ecid, &output)?;
            println!("Restore diagnostics saved to {}", output.display());
        }
        #[cfg(target_os = "macos")]
        Command::EnterDfu => zalivka::macos::enter_dfu()?,
        #[cfg(target_os = "macos")]
        Command::EnterDfuHelper { prompt } => zalivka::macos::run_dfu_helper(prompt.as_deref())?,
        #[cfg(feature = "gui")]
        Command::Gui => crate::gui::run(),
        Command::Doctor => {
            let diagnostics = operations::doctor()?;
            print_json(&diagnostics)?;
            ensure!(
                diagnostics.iter().all(|d| d.accessible),
                "USB diagnostics found inaccessible devices; see the errors above"
            );
        }
        Command::Drivers(command) => command.run()?,
        Command::BootState { ipsw, ecid, load_ibss } => {
            print_json(&restore::probe_boot_state(&ipsw, ecid, load_ibss)?)?;
        }
        Command::Verify {
            ipsw,
            checksum,
            aea_key,
            aea_private_key,
            online,
        } => {
            let options =
                aea::Options::from_inputs(aea_key.as_deref(), aea_private_key.as_deref(), online)?;
            print_json(&operations::verify_with_options(&ipsw, checksum.as_deref(), &options)?)?;
        }
        Command::Detect { json } => detect(json)?,
        Command::Inspect { ipsw, json } => inspect(&ipsw, json)?,
        Command::Plan {
            ipsw,
            ecid,
            identity,
            revive,
            check_filesystems,
            aea_key,
            aea_private_key,
        } => {
            let target = match identity {
                Some(index) => PlanTarget::Identity(index),
                None => PlanTarget::Device(ecid.context("missing ECID")?),
            };
            let behavior = if revive {
                Behavior::Update
            } else {
                Behavior::Erase
            };
            let options = check_filesystems
                .then(|| {
                    aea::Options::from_inputs(aea_key.as_deref(), aea_private_key.as_deref(), false)
                })
                .transpose()?;
            print_json(&plan(&mut Ipsw::open(&ipsw)?, target, behavior, options.as_ref())?)?;
        }
        Command::TssRequest { ipsw, ecid, identity, output } => {
            let usb = usb::RecoveryUsb::open(ecid)?;
            let ipsw = Ipsw::open(&ipsw)?;
            let identity = ipsw.select_behavior(&usb.info, identity, Behavior::Erase)?;
            let request = tss::request(&usb.info, &identity)?;
            request.to_writer_xml(zalivka::storage::create_output(&output)?)?;
            println!("TSS request saved to {}", output.display());
        }
        Command::Download { url, output, sha256 } => {
            net::download(&url, &output, &sha256)?;
            println!("Verified firmware saved to {}", output.display());
        }
        Command::Fetch { ecid, firmware_dir } => {
            let path = operations::fetch(ecid, firmware_dir.as_deref(), None)?;
            println!("Verified firmware saved to {}", path.display());
        }
        Command::Restore { args, erase } => {
            ensure!(erase, "--erase is required");
            args.run(Behavior::Erase)?;
        }
        Command::Revive(args) => args.run(Behavior::Update)?,
    }
    Ok(())
}

impl DriverCommand {
    fn run(self) -> Result<()> {
        match self {
            Self::Status => print_json(&drivers::host_status()?)?,
            Self::Prepare => {
                drivers::prepare_windows()?;
            }
            Self::Reset => {
                drivers::reset_windows()?;
            }
            Self::Export { directory, pid, interface } => {
                drivers::export(&directory, pid, interface)?;
                println!(
                    "Driver sources saved to {}. Windows INF requires a signed CAT before installation.",
                    directory.display()
                );
            }
            Self::Install { inf } => {
                println!("Driver package installed. Reboot required: {}", drivers::install(&inf)?);
            }
            Self::InstallUdev => {
                drivers::install_udev()?;
                println!("udev rules installed. Reconnect the USB cable.");
            }
        }
        Ok(())
    }
}

fn detect(json: bool) -> Result<()> {
    let devices = usb::detect()?;
    if json {
        return print_json(&devices);
    }
    if devices.is_empty() {
        println!("No Apple DFU/recovery devices found.");
    }
    for device in devices {
        println!(
            "ECID {:016x}  CPID {:04x}  BDID {:02x}  {:?}",
            device.ecid, device.chip_id, device.board_id, device.mode
        );
    }
    Ok(())
}

fn inspect(path: &Path, json: bool) -> Result<()> {
    let (firmware, identities) = Ipsw::inspect(path)?;
    let version = firmware.version.as_deref().unwrap_or("?");
    let build = firmware.build.as_deref().unwrap_or("?");
    if json {
        return print_json(&json!({
            "version": version, "build": build, "products": firmware.products,
            "build_manifest_sha256": firmware.build_manifest_sha256, "identities": identities,
        }));
    }
    println!("Version: {version}  Build: {build}");
    println!("Products: {}", firmware.products.join(", "));
    for identity in identities {
        println!(
            "[{}] {}  CPID {:04x}  BDID {:02x}  {}  {} ({} components)",
            identity.index,
            identity.device_class,
            identity.chip_id,
            identity.board_id,
            identity.restore_behavior,
            identity.variant,
            identity.components
        );
    }
    Ok(())
}

fn plan_target(devices: Vec<DeviceInfo>, ecid: u64) -> Result<DeviceInfo> {
    let mut matching = devices.into_iter().filter(|device| device.ecid == ecid);
    let device = matching.next().context("DFU device with this ECID not found")?;
    ensure!(matching.next().is_none(), "multiple USB devices report ECID {ecid:016x}");
    ensure!(device.mode.can_restore(), "enter DFU before planning a restore");
    Ok(device)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PlanTarget {
    Device(u64),
    Identity(usize),
}

#[derive(serde::Serialize)]
pub(super) struct Plan {
    ecid: Option<String>,
    device_mode: Option<Mode>,
    pub(super) hardware_checked: bool,
    pub(super) port_controller_checked: bool,
    pub(super) firmware: FirmwareInfo,
    pub(super) identity: IdentitySummary,
    pub(super) filesystem_bytes: u64,
    pub(super) filesystem_checks: Option<Vec<FileVerification>>,
    boot_components_verified: bool,
    hardware_restore_validated: bool,
    validation_scope: &'static str,
    limitations: [&'static str; 2],
    iboot_firmware_stages: [Vec<restore::IBootStep>; 2],
    runtime_operations_known: bool,
}

/// Shared by the terminal and desktop. No upload, signing or key download.
pub(super) fn plan(
    ipsw: &mut Ipsw,
    target: PlanTarget,
    behavior: Behavior,
    filesystems: Option<&aea::Options>,
) -> Result<Plan> {
    let (mut identity, ecid, mode) = match target {
        PlanTarget::Identity(index) => (ipsw.identity(index)?, None, None),
        PlanTarget::Device(ecid) => {
            let device = plan_target(usb::detect()?, ecid)?;
            let identity = ipsw.select_behavior(&device, None, behavior)?;
            // Port DFU exposes the controller, not the SoC signing parameters.
            if device.mode == Mode::Dfu {
                identity.device_parameters(&device)?;
            } else {
                restore::check_port_dfu(ipsw, &device, &identity)?;
            }
            (identity, Some(format!("{ecid:016x}")), Some(device.mode))
        }
    };
    let summary = identity.summary()?;
    identity.validate_behavior(behavior)?;
    let stages = restore::preflight(ipsw, &mut identity)?;
    let checks = filesystems
        .map(|options| ipsw.check_filesystems_with_options(&identity, options))
        .transpose()?;
    zalivka::progress::check_cancelled()?;
    Ok(Plan {
        ecid,
        device_mode: mode,
        hardware_checked: mode == Some(Mode::Dfu),
        port_controller_checked: mode == Some(Mode::PortDfu),
        firmware: ipsw.firmware_info()?,
        identity: summary,
        filesystem_bytes: ipsw.size(identity.path("OS")?)?,
        filesystem_checks: checks,
        boot_components_verified: true,
        hardware_restore_validated: false,
        validation_scope: if filesystems.is_some() {
            "boot components and selected filesystems, subject to the reported skipped checks"
        } else {
            "boot components only"
        },
        limitations: [
            "firmware updaters require explicit device requests or an unambiguous namespace with a verified plist payload bundle",
            "reconnection requires restored to continue and issue fresh data requests; no byte-offset replay",
        ],
        iboot_firmware_stages: stages,
        runtime_operations_known: false,
    })
}

#[cfg(test)]
#[path = "../tests/unit/cli.rs"]
mod tests;
