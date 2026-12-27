//! Manifest identities and selection of erase, upgrade and recoveryOS variants.
use super::{FirmwareInfo, Ipsw, component_path};
use crate::{device::DeviceInfo, wire};
use anyhow::{Context, Result, bail, ensure};
use plist::Value;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub(super) fn recovery_variant(value: &Value) -> Result<Option<&str>> {
    recovery_variant_from_info(wire::dictionary_at(value, &["Info"])?)
}

fn recovery_variant_from_info(info: &plist::Dictionary) -> Result<Option<&str>> {
    let mut selected = None;
    for key in ["MacOSVariant", "RecoveryVariant"] {
        if let Some(value) = info.get(key) {
            let variant = value
                .as_string()
                .filter(|value| !value.is_empty())
                .with_context(|| format!("invalid recoveryOS variant name in {key}"))?;
            ensure!(
                selected.is_none_or(|previous| previous == variant),
                "conflicting MacOSVariant and RecoveryVariant"
            );
            selected = Some(variant);
        }
    }
    Ok(selected)
}

pub(super) fn manifest_location(value: &Value) -> Result<(&str, &str)> {
    Ok((
        recovery_variant(value)?.unwrap_or(wire::string(value, &["Info", "Variant"])?),
        wire::string(value, &["Info", "DeviceClass"])?,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Behavior {
    Erase,
    Update,
}
impl Behavior {
    pub fn name(self) -> &'static str {
        match self {
            Self::Erase => "Erase",
            Self::Update => "Update",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct IdentitySummary {
    pub index: usize,
    pub chip_id: u64,
    pub board_id: u64,
    pub device_class: String,
    pub variant: String,
    pub restore_behavior: String,
    pub macos_variant: Option<String>,
    pub components: usize,
}

pub(super) type FileTypes = HashMap<String, Option<[u8; 4]>>;

pub(super) fn component_type(
    name: &str,
    entry: &Value,
    types: &FileTypes,
) -> Result<Option<[u8; 4]>> {
    if let Some(tag) = crate::img4::component_tag(name, Some(entry))? {
        return Ok(Some(tag));
    }
    Ok(component_path(entry)?.and_then(|path| types.get(path)).copied().flatten())
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub index: usize,
    pub value: Value,
    pub(super) file_types: FileTypes,
    pub(super) measurement_types: HashMap<String, [u8; 4]>,
}

impl Identity {
    /// ROM DFU can omit SDOM. Signing obtains it from the matching firmware
    /// identity, as Apple's request format specifies, and checks any USB value.
    pub fn device_parameters(&self, device: &DeviceInfo) -> Result<DeviceInfo> {
        ensure!(
            device.mode != crate::device::Mode::PortDfu,
            "SoC signing requires SoC DFU, not Port DFU"
        );
        for (name, actual) in [("ApChipID", device.chip_id), ("ApBoardID", device.board_id)] {
            ensure!(
                wire::number_at(&self.value, &[name])? == u64::from(actual),
                "signing identity {name} disagrees with connected device"
            );
        }
        let domain = u32::try_from(wire::number_at(&self.value, &["ApSecurityDomain"])?)?;
        ensure!(
            device.security_domain.is_none_or(|actual| actual == domain),
            "signing identity ApSecurityDomain disagrees with connected device"
        );
        let mut device = device.clone();
        device.security_domain = Some(domain);
        Ok(device)
    }

    pub fn new(index: usize, value: Value) -> Self {
        Self {
            index,
            value,
            file_types: HashMap::new(),
            measurement_types: HashMap::new(),
        }
    }

    pub fn manifest(&self) -> Result<&plist::Dictionary> {
        wire::dictionary_at(&self.value, &["Manifest"])
    }

    pub fn info(&self, key: &str) -> Result<&Value> {
        wire::get(&self.value, &["Info", key])
    }

    pub fn path(&self, name: &str) -> Result<&str> {
        component_path(wire::get(&self.value, &["Manifest", name])?)?
            .with_context(|| format!("missing component path {name}"))
    }

    pub fn component_by_type(&self, tag: &[u8; 4]) -> Result<Option<&str>> {
        let mut selected = None;
        for (name, entry) in self.manifest()? {
            if self.entry_type(name, entry)? == Some(*tag) {
                ensure!(selected.is_none(), "ambiguous Img4PayloadType {tag:?}");
                selected = Some(name.as_str());
            }
        }
        Ok(selected)
    }

    /// An explicit manifest override takes precedence over the file's IM4P tag.
    pub fn payload_type(&self, name: &str) -> Result<Option<[u8; 4]>> {
        self.entry_type(name, wire::get(&self.value, &["Manifest", name])?)
    }

    pub(crate) fn entry_type(&self, name: &str, entry: &Value) -> Result<Option<[u8; 4]>> {
        component_type(name, entry, &self.file_types)
    }

    /// A raw image can have a ticket measurement without being an IM4P payload.
    pub(crate) fn measurement_type(&self, name: &str) -> Result<Option<[u8; 4]>> {
        Ok(self
            .payload_type(name)?
            .or_else(|| self.measurement_types.get(name).copied()))
    }

    pub fn require_component_type(&self, tag: &[u8; 4]) -> Result<&str> {
        self.component_by_type(tag)?.with_context(|| {
            format!(
                "IPSW has no component with payload type {} from manifest or IM4P",
                String::from_utf8_lossy(tag)
            )
        })
    }

    pub fn is_macos(&self) -> Result<bool> {
        recovery_variant(&self.value)?;
        Ok(wire::optional(&self.value, &["Info", "MacOSVariant"])?.is_some())
    }

    pub fn behavior(&self) -> Result<Behavior> {
        match self.info("RestoreBehavior")?.as_string() {
            Some("Erase") => Ok(Behavior::Erase),
            Some("Update") => Ok(Behavior::Update),
            value => bail!("invalid restore behavior {value:?}"),
        }
    }

    pub fn validate_behavior(&self, behavior: Behavior) -> Result<()> {
        ensure!(
            self.behavior()? == behavior,
            "selected identity does not match requested behavior"
        );
        Ok(())
    }

    pub fn summary(&self) -> Result<IdentitySummary> {
        IdentitySummary::from_value(self.index, &self.value)
    }
}

impl IdentitySummary {
    /// Omit companion variants from DFU choices without renumbering the
    /// BuildManifest entries. Different boards can reuse the same variant name.
    pub fn retain_restore_targets(identities: &mut Vec<Self>) {
        let referenced: HashSet<_> = identities
            .iter()
            .filter_map(|id| Some((id.chip_id, id.board_id, id.macos_variant.clone()?)))
            .collect();
        identities
            .retain(|id| !referenced.contains(&(id.chip_id, id.board_id, id.variant.clone())));
    }

    fn from_value(index: usize, value: &Value) -> Result<Self> {
        Self::from_fields(
            index,
            wire::get(value, &["ApChipID"])?,
            wire::get(value, &["ApBoardID"])?,
            wire::dictionary_at(value, &["Info"])?,
            wire::dictionary_at(value, &["Manifest"])?.len(),
        )
    }

    fn from_fields(
        index: usize,
        chip: &Value,
        board: &Value,
        info: &plist::Dictionary,
        components: usize,
    ) -> Result<Self> {
        let text = |key| {
            info.get(key)
                .and_then(Value::as_string)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .with_context(|| format!("invalid {key}"))
        };
        Ok(Self {
            index,
            chip_id: wire::number(chip)?,
            board_id: wire::number(board)?,
            device_class: text("DeviceClass")?,
            variant: text("Variant")?,
            restore_behavior: text("RestoreBehavior")?,
            macos_variant: recovery_variant_from_info(info)?.map(str::to_owned),
            components,
        })
    }
}

impl Ipsw {
    /// Read the metadata for the identity picker and inspect command. Count
    /// component names without constructing their nested signing dictionaries.
    pub fn inspect(path: &std::path::Path) -> Result<(FirmwareInfo, Vec<IdentitySummary>)> {
        Self::inspect_file(path, std::fs::File::open(path).context("opening IPSW")?)
    }

    pub(crate) fn inspect_file(
        path: &std::path::Path,
        file: std::fs::File,
    ) -> Result<(FirmwareInfo, Vec<IdentitySummary>)> {
        #[derive(Deserialize)]
        struct Index {
            #[serde(rename = "BuildIdentities")]
            identities: Vec<Brief>,
            #[serde(rename = "SupportedProductTypes")]
            products: Vec<String>,
            #[serde(rename = "ProductVersion")]
            version: Option<String>,
            #[serde(rename = "ProductBuildVersion")]
            build: Option<String>,
        }
        struct Brief(IdentitySummary);
        impl<'de> Deserialize<'de> for Brief {
            fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                use serde::de::{Error, IgnoredAny};
                #[derive(Deserialize)]
                struct Fields {
                    #[serde(rename = "ApChipID")]
                    chip: Value,
                    #[serde(rename = "ApBoardID")]
                    board: Value,
                    #[serde(rename = "Info")]
                    info: plist::Dictionary,
                    #[serde(rename = "Manifest")]
                    manifest: HashMap<String, IgnoredAny>,
                }
                let id = Fields::deserialize(input)?;
                IdentitySummary::from_fields(0, &id.chip, &id.board, &id.info, id.manifest.len())
                    .map(Self)
                    .map_err(D::Error::custom)
            }
        }

        let mut archive = Self::open_archive(path, file)?;
        let (index, digest) = Self::read_manifest(&mut archive, |events| {
            let mut events = events.peekable();
            if !matches!(events.peek(), Some(Ok(plist::stream::Event::StartDictionary(_)))) {
                // A positional array is never a BuildManifest. Check its
                // structure and depth without constructing a tree of values.
                for event in events {
                    event?;
                }
                bail!("expected BuildManifest dictionary");
            }
            Ok(Index::deserialize(&mut plist::Deserializer::new(events))?)
        })?;
        ensure!(!index.identities.is_empty(), "BuildIdentities must be a nonempty array");
        ensure!(
            !index.products.is_empty() && index.products.iter().all(|product| !product.is_empty()),
            "IPSW must declare nonempty SupportedProductTypes"
        );
        let identities = index
            .identities
            .into_iter()
            .enumerate()
            .map(|(index, Brief(mut summary))| {
                summary.index = index;
                summary
            })
            .collect();
        let firmware = FirmwareInfo {
            version: index.version,
            build: index.build,
            products: index.products,
            build_manifest_sha256: base16ct::lower::encode_string(&digest),
        };
        Ok((firmware, identities))
    }

    pub(super) fn identity_values(&self) -> impl Iterator<Item = (usize, &Value)> {
        self.manifest
            .as_dictionary()
            .and_then(|d| d.get("BuildIdentities"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
    }

    pub fn identity_summaries(&self) -> impl Iterator<Item = Result<IdentitySummary>> {
        self.identity_values()
            .map(|(index, value)| IdentitySummary::from_value(index, value))
    }

    pub fn identity(&self, index: usize) -> Result<Identity> {
        let (_, value) = self
            .identity_values()
            .nth(index)
            .context("identity index does not exist")?;
        Ok(Identity::new(index, value.clone()))
    }

    pub fn select_behavior(
        &self,
        device: &DeviceInfo,
        index: Option<usize>,
        behavior: Behavior,
    ) -> Result<Identity> {
        self.identity(Self::behavior_index(self.identity_summaries(), device, index, behavior)?)
    }

    /// Catalog checks only need a match, not a deep copy of its component tree.
    pub(crate) fn behavior_index(
        identities: impl Iterator<Item = Result<IdentitySummary>>,
        device: &DeviceInfo,
        index: Option<usize>,
        behavior: Behavior,
    ) -> Result<usize> {
        let hardware = device.hardware_ids();
        Self::matching_identity(identities, hardware, index, None, behavior)?.with_context(|| {
            format!(
                "IPSW has no matching {} identity for CPID {:04x}, BDID {:02x}",
                behavior.name(),
                hardware.0,
                hardware.1
            )
        })
    }

    /// Absence is valid for bridgeOS; ambiguity and malformed identities are errors.
    pub fn recovery_identity(
        &self,
        device: &DeviceInfo,
        restore: &Identity,
    ) -> Result<Option<Identity>> {
        self.recovery_for(device.hardware_ids(), restore)
    }

    pub(super) fn recovery_for(
        &self,
        hardware: (u32, u32),
        restore: &Identity,
    ) -> Result<Option<Identity>> {
        let Some(variant) = recovery_variant(&restore.value)? else {
            return Ok(None);
        };
        let index = Self::matching_identity(
            self.identity_summaries(),
            hardware,
            None,
            Some(variant),
            Behavior::Erase,
        )?
        .with_context(|| format!("declared recoveryOS variant {variant:?} is absent from IPSW"))?;
        self.identity(index).map(Some)
    }

    fn matching_identity(
        identities: impl Iterator<Item = Result<IdentitySummary>>,
        (chip, board): (u32, u32),
        index: Option<usize>,
        variant: Option<&str>,
        behavior: Behavior,
    ) -> Result<Option<usize>> {
        let mut matches = Vec::new();
        for summary in identities {
            let summary = summary?;
            if summary.chip_id != u64::from(chip) || summary.board_id != u64::from(board) {
                continue;
            }
            if index.is_some_and(|index| summary.index != index) {
                continue;
            }
            if let Some(variant) = variant
                && summary.variant != variant
            {
                continue;
            }
            if summary.restore_behavior != behavior.name() {
                continue;
            }
            matches.push(summary);
        }
        if index.is_none() && variant.is_none() && matches.len() > 1 {
            IdentitySummary::retain_restore_targets(&mut matches);
            ensure!(
                !matches.is_empty(),
                "matching {} build identities form a variant reference cycle; specify --identity",
                behavior.name()
            );
        }
        match matches.len() {
            1 => Ok(Some(matches[0].index)),
            0 => Ok(None),
            _ => bail!(
                "ambiguous {} build identities {:?}{}",
                variant.unwrap_or(behavior.name()),
                matches.iter().map(|id| id.index).collect::<Vec<_>>(),
                if variant.is_some() {
                    ""
                } else {
                    "; specify --identity"
                }
            ),
        }
    }
}
