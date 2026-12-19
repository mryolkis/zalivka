//! Desktop actions call the same native operations as the terminal.
use super::Picker;
use anyhow::{Result, ensure};
use std::path::Path;
use zalivka::{catalog, device::parse_ecid, drivers, ipsw::Behavior, operations};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Revive,
    Restore,
    Download,
    Verify,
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

#[derive(Clone, Default)]
pub(super) struct Setup {
    pub(super) ecid: String,
    pub(super) use_local_ipsw: bool,
    pub(super) ipsw: String,
    pub(super) cache: String,
    pub(super) tokens: String,
    pub(super) connect_data: String,
    pub(super) release: Option<catalog::Release>,
}

fn optional_path(text: &str) -> Option<&Path> {
    let path = text.trim();
    (!path.is_empty()).then(|| Path::new(path))
}

pub(super) fn is_ipsw(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ipsw"))
}

impl Setup {
    pub(super) fn set_path(&mut self, picker: Picker, path: &Path) {
        let field = match picker {
            Picker::Firmware => {
                self.use_local_ipsw = true;
                &mut self.ipsw
            }
            Picker::Cache => &mut self.cache,
            Picker::Tokens => &mut self.tokens,
            Picker::Connect => &mut self.connect_data,
        };
        *field = path.display().to_string();
    }

    pub(super) fn parsed_ecid(&self) -> Result<u64> {
        parse_ecid(self.ecid.trim()).map_err(anyhow::Error::msg)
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
        if action == Action::Verify || (action.writes_device() && self.use_local_ipsw) {
            self.local_file()?;
        }
        if action.writes_device() || action == Action::Download {
            self.parsed_ecid()?;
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
            ecid: self.parsed_ecid()?,
            identity: None,
            transcript: Some(transcript.to_path_buf()),
            authorization_tokens: optional_path(&self.tokens).map(Path::to_owned),
            apple_connect_data: optional_path(&self.connect_data).map(Path::to_owned),
        })
    }

    pub(super) fn run(&self, action: Action, transcript: &Path) -> Result<()> {
        match action {
            Action::Restore => self.restore_options(transcript)?.run(Behavior::Erase)?,
            Action::Revive => self.restore_options(transcript)?.run(Behavior::Update)?,
            Action::Download => {
                operations::fetch(
                    self.parsed_ecid()?,
                    self.cache_directory(),
                    self.release.as_ref(),
                )?;
            }
            Action::Verify => {
                operations::verify_with_options(self.local_file()?, None, &Default::default())?;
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
        Ok(())
    }
}
