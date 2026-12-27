//! Desktop actions call the same native operations as the terminal.
use super::Picker;
use crate::cli::{Plan, PlanTarget};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use zalivka::{
    aea, catalog, drivers,
    ipsw::{Behavior, FirmwareInfo, IdentitySummary, Ipsw},
    operations,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Revive,
    Restore,
    Download,
    Verify,
    Inspect,
    Plan,
    Doctor,
    PrepareWindows,
    InstallUdev,
    ResetDrivers,
    EnterDfu,
}

pub(super) struct Labels {
    pub(super) title: &'static str,
    pub(super) completed: &'static str,
    pub(super) log_name: &'static str,
}

impl Action {
    pub(super) fn labels(self) -> Labels {
        let (title, completed, log_name) = match self {
            Self::Revive => ("Revive", "Revive complete", "revive"),
            Self::Restore => ("Restore", "Restore complete", "restore"),
            Self::Download => ("Firmware download", "Firmware downloaded", "fetch"),
            Self::Verify => ("IPSW verification", "IPSW verified", "verify"),
            Self::Inspect => ("Reading IPSW metadata", "IPSW metadata loaded", "inspect"),
            Self::Plan => ("Restore plan", "Restore plan checked", "plan"),
            Self::Doctor => ("USB diagnostics", "Diagnostics complete", "doctor"),
            Self::PrepareWindows => ("Windows setup", "Windows setup complete", "drivers"),
            Self::InstallUdev => ("Linux USB setup", "USB access configured", "udev"),
            Self::ResetDrivers => {
                ("Reset Apple USB drivers", "USB driver reset complete", "drivers")
            }
            Self::EnterDfu => ("Enter DFU mode", "Mac entered DFU mode", "enter-dfu"),
        };
        Labels { title, completed, log_name }
    }

    pub(super) fn requires_admin(self) -> bool {
        matches!(
            self,
            Self::PrepareWindows | Self::ResetDrivers | Self::InstallUdev | Self::EnterDfu
        )
    }

    pub(super) fn writes_device(self) -> bool {
        matches!(self, Self::Revive | Self::Restore)
    }
}

#[derive(Default)]
pub(super) struct Setup {
    pub(super) ecid: Option<u64>,
    pub(super) use_local_ipsw: bool,
    pub(super) ipsw: String,
    pub(super) verification: VerificationOptions,
    pub(super) plan: Option<Box<PlanSetup>>,
    pub(super) cache: String,
    pub(super) release: Option<catalog::Release>,
}

#[derive(Clone, Default)]
pub(super) struct VerificationOptions {
    pub(super) checksum: String,
    pub(super) aea_key: String,
    pub(super) private_key: String,
    pub(super) online: bool,
}

pub(super) enum Outcome {
    Verified(VerificationSummary),
    Inspected(Box<PlanSetup>),
    Planned {
        plan: Box<Plan>,
        report_name: Option<String>,
    },
    Downloaded {
        path: PathBuf,
        sha1: Option<[u8; 20]>,
    },
}

impl Outcome {
    pub(super) fn report(&self) -> Option<&Option<String>> {
        match self {
            Self::Verified(summary) => Some(&summary.report_name),
            Self::Planned { report_name, .. } => Some(report_name),
            _ => None,
        }
    }
}

pub(super) struct PlanSetup {
    pub(super) firmware: FirmwareInfo,
    pub(super) identities: Vec<IdentitySummary>,
    pub(super) target: Option<PlanTarget>,
    pub(super) search: String,
    pub(super) behavior: Behavior,
    pub(super) filesystems: bool,
}

impl PlanSetup {
    fn inspect(path: &Path) -> Result<Self> {
        let (firmware, mut identities) = Ipsw::inspect(path)?;
        IdentitySummary::retain_restore_targets(&mut identities);
        let behavior = if identities.iter().any(|id| id.restore_behavior == "Update") {
            Behavior::Update
        } else {
            Behavior::Erase
        };
        let mut plan = Self {
            firmware,
            identities,
            target: None,
            search: String::new(),
            behavior,
            filesystems: false,
        };
        plan.select_unique();
        Ok(plan)
    }

    pub(super) fn selected_identity(&self) -> Option<&IdentitySummary> {
        let PlanTarget::Identity(index) = self.target? else {
            return None;
        };
        self.identities
            .iter()
            .find(|id| id.index == index && id.restore_behavior == self.behavior.name())
    }

    pub(super) fn blocked_reason(&self, connected: Option<u64>) -> Option<&'static str> {
        match self.target {
            Some(PlanTarget::Device(ecid)) => {
                (connected != Some(ecid)).then_some("The selected Mac is unavailable in DFU mode")
            }
            _ => self.selected_identity().is_none().then_some("Select a build identity"),
        }
    }

    pub(super) fn select_unique(&mut self) {
        let mut matching = self
            .identities
            .iter()
            .filter(|id| id.restore_behavior == self.behavior.name());
        self.target = match (matching.next(), matching.next()) {
            (Some(id), None) => Some(PlanTarget::Identity(id.index)),
            _ => None,
        };
    }
}

pub(super) struct VerificationSummary {
    pub(super) version_build: Option<(String, String)>,
    pub(super) entries: usize,
    pub(super) digests: usize,
    pub(super) crc_only: usize,
    pub(super) unchecked_aea: usize,
    pub(super) incomplete_im4m: usize,
    pub(super) checksum_verified: bool,
    pub(super) report_name: Option<String>,
}

impl VerificationSummary {
    pub(super) fn partial(&self) -> bool {
        self.unchecked_aea > 0
            || self.incomplete_im4m > 0
            || (self.crc_only > 0 && !self.checksum_verified)
    }
}

impl VerificationOptions {
    fn keys(&self, online: bool) -> Result<aea::Options> {
        let key = self.aea_key.trim();
        aea::Options::from_inputs(
            (!key.is_empty()).then_some(key),
            optional_path(&self.private_key),
            online,
        )
    }

    fn verify(&self, ipsw: &Path, path: &Path) -> Result<VerificationSummary> {
        let options = self.keys(self.online)?;
        let checksum = self.checksum.trim();
        let report = operations::verify_with_options(
            ipsw,
            (!checksum.is_empty()).then_some(checksum),
            &options,
        )?;
        let report_name = save_report(path, &report)?;
        Ok(VerificationSummary {
            entries: report.entries,
            digests: report.manifest_digests,
            crc_only: report.crc_only_files(),
            unchecked_aea: report.unchecked_aea_files(),
            incomplete_im4m: report.incomplete_im4m(),
            checksum_verified: report.archive_checksum_verified,
            version_build: report.firmware.version.zip(report.firmware.build),
            report_name,
        })
    }
}

fn save_report(path: &Path, report: &impl serde::Serialize) -> Result<Option<String>> {
    let save = || -> Result<()> {
        let mut file =
            tempfile::NamedTempFile::new_in(path.parent().context("missing log directory")?)?;
        crate::cli::write_json(&mut file, report)?;
        zalivka::progress::check_cancelled()?;
        file.persist_noclobber(path)?;
        Ok(())
    };
    match save() {
        Ok(()) => {
            zalivka::log!(Info, "ipsw", "Verification report saved to {}", path.display());
            Ok(path.file_name().map(|name| name.to_string_lossy().into_owned()))
        }
        Err(error) => {
            zalivka::progress::check_cancelled()?;
            zalivka::log!(Warning, "ipsw", "Could not save verification report: {error:#}");
            Ok(None)
        }
    }
}

fn optional_path(text: &str) -> Option<&Path> {
    let path = text.trim();
    (!path.is_empty()).then(|| Path::new(path))
}

pub(super) fn is_ipsw(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ipsw"))
}

impl Setup {
    // Keep file selections, credentials and online verification session-only.
    pub(super) fn load_cache(directory: &Path) -> String {
        std::fs::read_to_string(directory.join("firmware-dir"))
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    pub(super) fn save_cache(&self, directory: &Path) -> Result<()> {
        zalivka::storage::write_atomic(
            &directory.join("firmware-dir"),
            self.cache.trim().as_bytes(),
        )
    }

    pub(super) fn set_path(&mut self, picker: Picker, path: &Path) {
        let field = match picker {
            Picker::Firmware => {
                self.use_local_ipsw = true;
                if path != self.ipsw_path() {
                    self.verification = VerificationOptions::default();
                    self.plan = None;
                }
                &mut self.ipsw
            }
            Picker::AeaPrivateKey => &mut self.verification.private_key,
            Picker::Cache => &mut self.cache,
        };
        *field = path.display().to_string();
    }

    fn required_ecid(&self) -> Result<u64> {
        self.ecid.filter(|&ecid| ecid != 0).context("Select a Mac")
    }

    pub(super) fn cache_directory(&self) -> Option<&Path> {
        optional_path(&self.cache)
    }

    pub(super) fn ipsw_path(&self) -> &Path {
        Path::new(self.ipsw.trim())
    }

    pub(super) fn local_file(&self) -> Result<&Path> {
        let path = self.ipsw_path();
        ensure!(is_ipsw(path), "Select an .ipsw file");
        ensure!(path.is_file(), "IPSW file not found");
        Ok(path)
    }

    pub(super) fn validate(&self, action: Action) -> Result<()> {
        if matches!(action, Action::Verify | Action::Inspect | Action::Plan)
            || (action.writes_device() && self.use_local_ipsw)
        {
            self.local_file()?;
        }
        if action == Action::Plan {
            self.plan
                .as_ref()
                .and_then(|plan| plan.target)
                .context("Select a build identity")?;
        }
        if action.writes_device() || action == Action::Download {
            self.required_ecid()?;
        }
        Ok(())
    }

    pub(super) fn restore_options(&self, transcript: &Path) -> Result<operations::Restore> {
        let (ipsw, firmware_dir, release) = if self.use_local_ipsw {
            (Some(self.local_file()?.to_owned()), None, None)
        } else {
            (None, self.cache_directory().map(Path::to_owned), self.release.clone())
        };
        Ok(operations::Restore {
            ipsw,
            firmware_dir,
            release,
            ecid: self.required_ecid()?,
            identity: None,
            transcript: Some(transcript.to_path_buf()),
            authorization_tokens: None,
            apple_connect_data: None,
        })
    }

    pub(super) fn run(&self, action: Action, transcript: &Path) -> Result<Option<Outcome>> {
        match action {
            Action::Restore => self.restore_options(transcript)?.run(Behavior::Erase)?,
            Action::Revive => self.restore_options(transcript)?.run(Behavior::Update)?,
            Action::Download => {
                let path = operations::fetch(
                    self.required_ecid()?,
                    self.cache_directory(),
                    self.release.as_ref(),
                )?;
                return Ok(Some(Outcome::Downloaded {
                    path,
                    sha1: self.release.as_ref().map(|release| release.sha1),
                }));
            }
            Action::Verify => {
                let summary = self
                    .verification
                    .verify(self.local_file()?, &transcript.with_extension("json"))?;
                return Ok(Some(Outcome::Verified(summary)));
            }
            Action::Inspect => {
                let selection = PlanSetup::inspect(self.local_file()?)?;
                return Ok(Some(Outcome::Inspected(Box::new(selection))));
            }
            Action::Plan => {
                let selection = self.plan.as_ref().context("Missing restore plan settings")?;
                let target = selection.target.context("Select a build identity")?;
                let keys =
                    selection.filesystems.then(|| self.verification.keys(false)).transpose()?;
                let mut ipsw = Ipsw::open(self.local_file()?)?;
                ensure!(
                    ipsw.firmware_info()?.build_manifest_sha256
                        == selection.firmware.build_manifest_sha256,
                    "IPSW BuildManifest changed since selection; reopen the plan"
                );
                let plan = crate::cli::plan(&mut ipsw, target, selection.behavior, keys.as_ref())?;
                let report_name = save_report(&transcript.with_extension("json"), &plan)?;
                return Ok(Some(Outcome::Planned { plan: Box::new(plan), report_name }));
            }
            Action::Doctor => {
                let report = operations::doctor()?;
                ensure!(
                    report.iter().all(|device| device.accessible),
                    "USB diagnostics found inaccessible devices"
                );
            }
            Action::PrepareWindows => {
                drivers::prepare_windows()?;
            }
            Action::InstallUdev => drivers::prepare_linux()?,
            Action::ResetDrivers => {
                drivers::reset_windows()?;
            }
            Action::EnterDfu => {
                #[cfg(target_os = "macos")]
                zalivka::macos::enter_dfu()?;
                #[cfg(not(target_os = "macos"))]
                anyhow::bail!("Automatic DFU entry is only available on macOS");
            }
        }
        Ok(None)
    }
}
