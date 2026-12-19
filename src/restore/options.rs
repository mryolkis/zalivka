use super::data_type::DataType;
use crate::{
    ipsw::{Behavior, Identity},
    wire,
};
use anyhow::{Context, Result};
use plist::{Dictionary, Value};

pub fn supported_data_types() -> Value {
    let mut types = DataType::supported_types();
    // Field names and legacy protocol vocabulary have no request handler.
    for name in [
        "DataType",
        "ProvisioningData",
        "FDRMemoryCommit",
        "RootData",
        "OverlayRootDataCount",
        "BasebandBootData",
        "BasebandStackData",
        "BasebandData",
        "DiagData",
        "BasebandUpdaterOutputData",
        "GrapeFWData",
        "HPMFWData",
        "SsoServiceTicket",
        "S3EOverride",
        "USBCOverride",
        "USBCFWData",
        "OpalFWData",
        "StockholmPostflight",
        "FileData",
        "FileDataDone",
        "RecoveryOSOverlayRootDataCount",
        "MessageUseStreamedImageFile",
    ] {
        types.insert(name.into(), false.into());
    }
    // A capability marker enabling Canary's self-test, not a V3 data envelope.
    types.insert("FirmwareUpdaterDataV3".into(), true.into());
    Value::Dictionary(types)
}

pub fn options(id: &Identity) -> Result<Value> {
    let behavior = id.behavior()?;
    let erase = behavior == Behavior::Erase;
    // The booleans mark optionality, not an on/off switch. Legacy required
    // message names must also be present.
    let mut d = Dictionary::from_iter([
        ("SupportedDataTypes", supported_data_types()),
        (
            "SupportedMessageTypes",
            Value::Dictionary(Dictionary::from_iter([
                ("MsgType", false),
                ("DataRequestMsg", false),
                ("AsyncDataRequestMsg", true),
                ("ProgressMsg", false),
                ("StatusMsg", false),
                ("CheckpointMsg", true),
                ("PreviousRestoreLogMsg", false),
                ("BBUpdateStatusMsg", false),
                ("ProvisioningInfo", false),
                ("ProvisioningAck", false),
                ("ProvisioningStatusMsg", false),
                ("ReceivedFinalStatusMsg", false),
                ("AsyncWait", true),
                ("RestoreProtocol", true),
                ("RestoreAttestation", true),
                ("RestoredCrash", true),
                ("CrashLog", true),
            ])),
        ),
        ("SupportedAsyncDataTypes", Value::Dictionary(DataType::async_types())),
        ("SupportedHostProtocols", Value::Array(vec!["MuxSocket".into()])),
        ("AuthInstallRestoreBehavior", behavior.name().into()),
        ("CreateFilesystemPartitions", erase.into()),
        ("FormatForAPFS", erase.into()),
        ("AutoBootDelay", 0u64.into()),
        ("BootImageType", "User".into()),
        ("SystemImageType", "User".into()),
        ("DFUFileType", "RELEASE".into()),
        ("FlashNOR", true.into()),
        ("SystemImage", true.into()),
        ("ShouldRestoreSystemImage", true.into()),
        ("PersonalizedDuringPreflight", true.into()),
        ("RootToInstall", false.into()),
        ("InstallDiags", false.into()),
        ("UpdateBaseband", false.into()),
        ("SkipPreflightPersonalization", false.into()),
    ]);
    if id.is_macos()? {
        for (key, enabled) in [
            ("AddSystemPartitionPadding", true),
            ("DisableUserAuthentication", true),
            ("FitSystemPartitionToContent", true),
            ("InstallRecoveryOS", true),
            ("MacOSSwapPerformed", true),
            ("MacOSVariantPresent", true),
            ("RecoveryOSUnpack", true),
            ("AllowUntetheredRestore", false),
            ("AuthInstallEnableSso", false),
            ("FormatForLwVM", false),
        ] {
            d.insert(key.into(), enabled.into());
        }
        d.insert("AuthInstallRecoveryOSVariant".into(), id.info("MacOSVariant")?.clone());
        for (field, option) in [
            ("recoveryOSPartitionSize", "recoveryOSPartitionSize"),
            ("MinimumSystemPartition", "SystemPartitionSize"),
        ] {
            if let Some(value) = wire::optional(&id.value, &["Info", field])? {
                wire::number(value).with_context(|| format!("invalid {field}"))?;
                d.insert(option.into(), value.clone());
            }
        }
    }
    if let Some(value) = wire::optional(&id.value, &["Info", "SystemPartitionPadding"])? {
        for (size, padding) in wire::dictionary(value).context("invalid SystemPartitionPadding")? {
            size.parse::<u64>()
                .with_context(|| format!("invalid SystemPartitionPadding key {size}"))?;
            wire::number(padding)
                .with_context(|| format!("invalid SystemPartitionPadding.{size}"))?;
        }
        d.insert("SystemPartitionPadding".into(), value.clone());
    }
    Ok(Value::Dictionary(d))
}

pub fn boot_arguments(id: &Identity) -> Result<&'static str> {
    Ok(if id.behavior()? == Behavior::Update {
        "setenvnp boot-args rd=md0 -progress -restore"
    } else {
        "setenvnp boot-args rd=md0 nand-enable-reformat=1 -progress -restore"
    })
}
