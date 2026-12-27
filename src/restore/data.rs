//! Responses to restored data requests and recovery assets.
use super::data_type::DataType;
use super::file_data::{FileDataWriter, send_file_data};
use super::images::{
    boot_object_path, bootability, image_data, nor_data, optional_name, serve_asr,
};
use super::{RestoreContext, RestoreSession};
use crate::{
    ipsw::{Identity, Ipsw},
    mux::{MuxStream, Session},
    net, tss, wire,
};
use anyhow::{Context, Result, ensure};
use plist::{Dictionary, Value};

fn request_arguments(message: &Value) -> String {
    ["ImageName", "ImageType", "UpdaterName", "MessageArgUpdaterName"]
        .into_iter()
        .filter_map(|key| {
            wire::string(message, &["Arguments", key])
                .ok()
                .map(|value| format!("{key}={value}"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

impl RestoreSession {
    pub fn serve(
        &mut self,
        session: &Session,
        main: &mut MuxStream,
        message: &Value,
    ) -> Result<()> {
        let (kind, data_type) = DataType::parse(wire::data_type(message)?)?;
        crate::log!(Debug, "restored:data", "{kind}: {}", request_arguments(message));
        let port = data_type.data_port(message, false)?;
        let mut service;
        let out = if port == 0 {
            main
        } else {
            service = session.connect_retry(port, super::DATA_PORT_TIMEOUT)?;
            &mut service
        };
        self.context
            .serve_on(|| Ok(&mut self.ipsw), session, out, message, (kind, data_type))
    }
}

impl RestoreContext {
    pub(super) fn serve_on<'a>(
        &self,
        ipsw: impl FnOnce() -> Result<&'a mut Ipsw>,
        session: &Session,
        out: &mut MuxStream,
        message: &Value,
        (kind, data_type): (&str, DataType),
    ) -> Result<()> {
        use DataType::*;

        // Resolve firmware identity only for handlers that consume it. Network,
        // preflight and optional RecoveryOS probes do not depend on an identity.
        let identity = || self.request_identity(message, data_type);
        // Generic boot objects use the restore ticket even for MacOSVariant
        // paths. Dedicated RecoveryOS* requests use the recovery signature instead.
        let response = match data_type {
            Asr | RecoveryAsr => {
                return serve_asr(ipsw()?, identity()?, out);
            }
            BuildIdentity => {
                let id = identity()?;
                let variant = match optional_name(message, "Variant")? {
                    Some(variant) => variant,
                    None => id.behavior()?.name(),
                };
                wire::dict([("BuildIdentityDict", id.value.clone()), ("Variant", variant.into())])
            }
            ReceiptManifest => wire::dict([(
                "ReceiptManifest",
                Value::Dictionary(identity()?.manifest()?.clone()),
            )]),
            RootTicket | RecoveryRootTicket => {
                let signed = if data_type == RecoveryRootTicket {
                    self.require_recovery()?
                } else {
                    &self.restore
                };
                wire::dict([("RootTicketData", Value::Data(tss::ticket(&signed.ticket)?.to_vec()))])
            }
            Empty => Value::Dictionary(Dictionary::new()),
            Component(tag) => {
                let id = identity()?;
                let component = id.require_component_type(tag)?;
                let bytes = ipsw()?.personalized(id, component, &self.restore.ticket)?;
                wire::dict([(format!("{kind}File"), Value::Data(bytes))])
            }
            PersonalizedBootObject | SourceBootObject => {
                return self.serve_boot_object(ipsw()?, session, out, message, data_type);
            }
            RecoveryImage => {
                let path = self.require_recovery()?.identity.path("OS")?;
                let requested = wire::number_or(message, &["Arguments", "DataChunkSize"], 0)?;
                return self.stream_file(ipsw()?, out, session, "RecoveryOS", path, requested);
            }
            RecoveryVersion => self.recovery_version()?,
            RecoveryAsset => {
                let key = wire::string(message, &["Arguments", "FWOverrideKey"])?;
                self.recovery_assets(ipsw()?, Some(key))?
            }
            RecoveryFirmware => self.recovery_assets(ipsw()?, None)?,
            RecoveryLocalPolicy => self.recovery_local_policy(message)?,
            Images => image_data(ipsw()?, identity()?, &self.restore.ticket, kind, message)?,
            Nor => nor_data(ipsw()?, identity()?, &self.restore.ticket, message)?,
            Bootability => return bootability(ipsw()?, out),
            Asset => return serve_asset(&self.assets, out, message),
            Firmware => {
                let args = wire::get(message, &["Arguments"])?;
                let response = if let Some(response) = crate::firmware::canary_response(args)? {
                    response
                } else {
                    let update =
                        crate::firmware::prepare(ipsw()?, identity()?, &self.device, args)?;
                    let response = tss::send_raw(update.request())?;
                    update.finish(response)?
                };
                return crate::firmware::send_response(out, response, args);
            }
        };
        let _trace = matches!(
            data_type,
            Component(_) | RecoveryAsset | RecoveryFirmware | RecoveryLocalPolicy | Images | Nor
        )
        .then(crate::logging::firmware_transfer);
        wire::send(out, &response).with_context(|| format!("sending restored response {kind}"))?;
        crate::log!(Debug, "restored:data", "{kind}: response sent");
        Ok(())
    }

    fn request_identity(&self, message: &Value, data_type: DataType) -> Result<&Identity> {
        let recovery = wire::flag(message, &["Arguments", "IsRecoveryOS"])?;
        if data_type == DataType::RecoveryAsr || recovery {
            Ok(&self.require_recovery()?.identity)
        } else {
            Ok(&self.restore.identity)
        }
    }

    fn serve_boot_object(
        &self,
        ipsw: &mut Ipsw,
        session: &Session,
        out: &mut MuxStream,
        message: &Value,
        data_type: DataType,
    ) -> Result<()> {
        let id = self.request_identity(message, data_type)?;
        let name = wire::string(message, &["Arguments", "ImageName"])?;
        let requested = wire::number_or(message, &["Arguments", "DataChunkSize"], 0)?;
        let global = name == "__GlobalManifest__";
        let global_optional =
            global && wire::flag(message, &["Arguments", "GlobalManifestOptional"])?;
        let path = boot_object_path(id, name, message)?;
        if data_type == DataType::SourceBootObject && global && !ipsw.contains(&path) {
            ensure!(
                wire::optional(&id.value, &["Info", "VariantSupportsGlobalSigning"])?.is_none()
                    || global_optional,
                "IPSW is missing required global manifest {path}"
            );
            crate::log!(Debug, "restored:data", "GlobalManifest missing: {path}");
            return wire::send(out, &wire::dict([("FileDataDone", true.into())]));
        }
        if matches!(name, "__GlobalManifest__" | "__RestoreVersion__" | "__SystemVersion__") {
            self.stream_file(ipsw, out, session, name, &path, requested)
        } else if data_type == DataType::PersonalizedBootObject {
            let bytes = ipsw.personalized(id, name, &self.restore.ticket)?;
            send_file_data(out, session, &self.assets, name, &bytes, requested)
        } else {
            let size = ipsw.size(&path)?;
            let mut writer =
                FileDataWriter::new(out, session, &self.assets, name, Some(size), requested);
            ipsw.stream_component(id, name, &mut writer)?;
            writer.finish()
        }
    }

    fn stream_file(
        &self,
        ipsw: &mut Ipsw,
        out: &mut MuxStream,
        session: &Session,
        name: &str,
        path: &str,
        requested: u64,
    ) -> Result<()> {
        let size = ipsw.size(path)?;
        let mut writer =
            FileDataWriter::new(out, session, &self.assets, name, Some(size), requested);
        ipsw.stream(path, &mut writer)?;
        writer.finish()
    }
}

fn serve_asset(
    assets: &net::AssetClient,
    out: &mut impl std::io::Write,
    message: &Value,
) -> Result<()> {
    let response = assets.response(message)?;
    let _trace = crate::logging::firmware_transfer();
    wire::send_binary(out, &response)
}
