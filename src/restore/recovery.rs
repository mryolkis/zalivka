//! RecoveryOS assets, version metadata and local-policy personalization.
use super::{RestoreContext, SignedIdentity, images::personalized_images};
use crate::{img4, ipsw::Ipsw, tss, wire};
use anyhow::{Context, Result};
use plist::{Dictionary, Value};

impl RestoreContext {
    pub(super) fn require_recovery(&self) -> Result<&SignedIdentity> {
        self.recovery
            .as_ref()
            .context("device requested a recoveryOS identity absent from this IPSW")
    }

    pub(super) fn recovery_assets(
        &self,
        ipsw: &mut Ipsw,
        override_key: Option<&str>,
    ) -> Result<Value> {
        let no_asset = || wire::dict([("RecoveryOSNoAssetFound", true.into())]);
        let Some(recovery) = self.recovery.as_ref() else {
            return Ok(no_asset());
        };
        let id = &recovery.identity;
        let ticket = &recovery.ticket;
        let images = if let Some(key) = override_key {
            let Some(name) = key.strip_prefix("RecoveryOS") else {
                return Ok(no_asset());
            };
            if !id.manifest()?.contains_key(name) {
                return Ok(no_asset());
            }
            Value::Data(ipsw.personalized(id, name, ticket)?)
        } else {
            let mut names = Vec::new();
            for (name, entry) in id.manifest()? {
                let loaded = wire::flag(entry, &["Info", "IsLoadedByiBoot"])?;
                let stage1 = wire::flag(entry, &["Info", "IsLoadedByiBootStage1"])?;
                if loaded || stage1 {
                    names.push(name.as_str());
                }
            }
            if names.is_empty() {
                return Ok(no_asset());
            }
            personalized_images(ipsw, id, ticket, names)?
        };
        Ok(wire::dict([("AdditionalBootImages", images)]))
    }

    pub(super) fn recovery_version(&self) -> Result<Value> {
        let id = &self.require_recovery()?.identity;
        let mut version = Dictionary::new();
        for key in ["BuildNumber", "Variant", "BuildTrain"] {
            if let Ok(value) = id.info(key) {
                version.insert(key.into(), value.clone());
            }
        }
        if let Ok(value) = id.info("ProductMarketingVersion") {
            version.insert("ProductVersion".into(), value.clone());
        }
        Ok(wire::dict([(
            "RecoveryOSVersionData",
            Value::Data(wire::xml(&Value::Dictionary(version))?),
        )]))
    }

    pub(super) fn recovery_local_policy(&self, message: &Value) -> Result<Value> {
        self.require_recovery()?;
        let args = wire::get(message, &["Arguments"])?;
        let local = tss::send(&tss::local_policy_request(
            &self.device,
            tss::ticket(&self.restore.ticket)?,
            Some(args),
        )?)
        .context("personalizing RecoveryOS Ap,LocalPolicy")?;
        let bytes = img4::personalize(&img4::empty_local_policy(), tss::ticket(&local)?)?;
        Ok(wire::dict([("Ap,LocalPolicy", Value::Data(bytes))]))
    }
}
