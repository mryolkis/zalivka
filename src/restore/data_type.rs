//! Implemented restored requests. Dispatch and async capabilities share this table.
use super::RESTORED_PORT;
use crate::wire;
use anyhow::{Context, Result, ensure};
use plist::{Dictionary, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DataType {
    BuildIdentity,
    ReceiptManifest,
    RootTicket,
    RecoveryRootTicket,
    Empty,
    Component(&'static [u8; 4]),
    PersonalizedBootObject,
    SourceBootObject,
    Asr,
    RecoveryAsr,
    RecoveryImage,
    RecoveryVersion,
    RecoveryAsset,
    RecoveryFirmware,
    RecoveryLocalPolicy,
    Images,
    Nor,
    Bootability,
    Asset,
    Firmware,
}

// In SupportedDataTypes, false is a required entry, not a disabled handler.
const REQUIRED: bool = false;
const OPTIONAL: bool = true;

impl DataType {
    // Wire name, handler, optionality. All handlers support asynchronous requests.
    const TYPES: &[(&str, Self, bool)] = &[
        ("BuildIdentityDict", Self::BuildIdentity, REQUIRED),
        ("BuildIdentityDictV2", Self::BuildIdentity, REQUIRED),
        ("ReceiptManifest", Self::ReceiptManifest, OPTIONAL),
        ("RootTicket", Self::RootTicket, REQUIRED),
        ("RecoveryOSRootTicketData", Self::RecoveryRootTicket, OPTIONAL),
        ("FDRTrustData", Self::Empty, REQUIRED),
        ("FirmwareUpdaterPreflight", Self::Empty, OPTIONAL),
        ("DeviceRestoreInfoPreflight", Self::Empty, OPTIONAL),
        ("KernelCache", Self::Component(b"krnl"), REQUIRED),
        ("DeviceTree", Self::Component(b"dtre"), OPTIONAL),
        ("SystemVolumeData", Self::Component(b"isys"), OPTIONAL),
        ("SystemImageRootHash", Self::Component(b"isys"), REQUIRED),
        ("SystemVolumeCanonicalMetadata", Self::Component(b"msys"), OPTIONAL),
        ("SystemImageCanonicalMetadata", Self::Component(b"msys"), REQUIRED),
        ("PersonalizedBootObjectV3", Self::PersonalizedBootObject, REQUIRED),
        ("SourceBootObjectV3", Self::SourceBootObject, REQUIRED),
        ("SourceBootObjectV4", Self::SourceBootObject, REQUIRED),
        ("SourceBootObjectV5", Self::SourceBootObject, OPTIONAL),
        ("SystemImageData", Self::Asr, REQUIRED),
        ("RecoveryOSASRImage", Self::RecoveryAsr, OPTIONAL),
        ("RecoveryOSImage", Self::RecoveryImage, OPTIONAL),
        ("RecoveryOSVersionData", Self::RecoveryVersion, OPTIONAL),
        ("RecoveryOSFileAssetImage", Self::RecoveryAsset, OPTIONAL),
        ("RecoveryOSIBootFWFilesImages", Self::RecoveryFirmware, OPTIONAL),
        ("RecoveryOSLocalPolicy", Self::RecoveryLocalPolicy, REQUIRED),
        ("FUDData", Self::Images, REQUIRED),
        // Presence enables early iBoot firmware, including J313 DCP.
        ("PersonalizedData", Self::Images, OPTIONAL),
        ("ImageData", Self::Images, OPTIONAL),
        ("EANData", Self::Images, REQUIRED),
        ("NORData", Self::Nor, REQUIRED),
        ("BootabilityBundle", Self::Bootability, REQUIRED),
        ("BootabilityBundleV2", Self::Bootability, REQUIRED),
        ("URLAsset", Self::Asset, OPTIONAL),
        ("StreamedImageDecryptionKey", Self::Asset, OPTIONAL),
        // MobileDevice dispatches both names to the same firmware handler.
        ("FirmwareUpdaterData", Self::Firmware, REQUIRED),
        ("FirmwareUpdaterDataV2", Self::Firmware, REQUIRED),
    ];

    // Return the canonical wire name as well as the handler. Async workers can
    // retain it without cloning the request's string or parsing the plist again.
    pub(super) fn parse(name: &str) -> Result<(&'static str, Self)> {
        Self::TYPES
            .iter()
            .find_map(|&(key, kind, _)| (key == name).then_some((key, kind)))
            .with_context(|| {
                format!("unsupported restored DataType {name}; the restore did not complete")
            })
    }

    pub(super) fn supported_types() -> Dictionary {
        Self::TYPES.iter().map(|(name, _, optional)| (*name, *optional)).collect()
    }

    pub(super) fn async_types() -> Dictionary {
        Self::TYPES.iter().map(|(name, _, _)| (*name, true)).collect()
    }

    pub(super) fn data_port(self, message: &Value, asynchronous: bool) -> Result<u16> {
        let port = wire::data_port(message, 0).context("invalid DataPort")?;
        ensure!(
            !matches!(self, Self::Asr | Self::RecoveryAsr) || port != 0,
            "strict restore requires an explicit ASR DataPort"
        );
        ensure!(
            !asynchronous || (port != 0 && port != RESTORED_PORT),
            "async request requires a separate DataPort"
        );
        Ok(port)
    }
}
