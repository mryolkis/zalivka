//! Filesystem transfer, boot objects and manifest-selected image collections.
use crate::{
    asr,
    ipsw::{Identity, Ipsw},
    mux::MuxStream,
    wire,
};
use anyhow::{Context, Result, ensure};
use plist::{Dictionary, Value};
use std::io::Write;

pub(super) fn serve_asr(ipsw: &mut Ipsw, id: &Identity, stream: &mut MuxStream) -> Result<()> {
    let mut image = ipsw.image(id.path("OS")?)?;
    let length = image.size();
    asr::transfer(stream, &mut image, length)
}

pub(super) fn bootability(ipsw: &mut Ipsw, out: &mut impl Write) -> Result<()> {
    let _trace = crate::logging::firmware_transfer();
    let mut entries = Vec::new();
    let mut names = std::collections::HashSet::new();
    for path in ipsw.files()? {
        let Some(relative) = path
            .strip_prefix("BootabilityBundle/")
            .or_else(|| path.strip_prefix("BootabilityBundleV2/"))
        else {
            continue;
        };
        let name = if let Some(name) = relative.strip_prefix("Restore/Bootability/") {
            name
        } else if relative == "Restore/Firmware/Bootability.dmg.trustcache" {
            "Bootability.trustcache"
        } else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        ensure!(
            name.trim_end_matches('/') != "TRAILER!!!"
                && names.insert(name.trim_end_matches('/').to_owned()),
            "duplicate or reserved Bootability entry {name}"
        );
        let mode = ipsw.unix_mode(&path)?;
        let size = ipsw.size(&path)?;
        let mut header = Vec::new();
        cpio_header(&mut header, name, mode, size)?;
        entries.push((header, path, size));
    }
    ensure!(!entries.is_empty(), "IPSW has no BootabilityBundle");
    for (header, path, size) in entries {
        out.write_all(&header)?;
        ensure!(ipsw.stream(&path, out)? == size, "truncated Bootability entry");
    }
    cpio_header(out, "TRAILER!!!", 0, 0)
}

pub fn cpio_header(out: &mut impl Write, name: &str, mode: u32, size: u64) -> Result<()> {
    crate::ipsw::validate_path(name).context("unsafe CPIO entry name")?;
    ensure!(
        name.len() < 0o777777 && size <= 0o77777777777 && mode <= 0o777777,
        "CPIO entry exceeds odc field sizes"
    );
    let header = format!(
        "070707{0:06o}{0:06o}{mode:06o}{0:06o}{0:06o}{1:06o}{0:06o}{0:011o}{namesize:06o}{size:011o}",
        0,
        1,
        namesize = name.len() + 1
    );
    ensure!(header.len() == 76 && !name.contains('\0'), "invalid CPIO header");
    out.write_all(header.as_bytes())?;
    out.write_all(name.as_bytes())?;
    out.write_all(&[0])?;
    Ok(())
}

fn string_argument<'a>(message: &'a Value, key: &str) -> Result<Option<&'a str>> {
    wire::optional(message, &["Arguments", key])?
        .map(|value| value.as_string().with_context(|| format!("invalid Arguments.{key}")))
        .transpose()
}

pub(super) fn optional_name<'a>(message: &'a Value, key: &str) -> Result<Option<&'a str>> {
    let name = string_argument(message, key)?;
    ensure!(name != Some(""), "invalid Arguments.{key}");
    Ok(name)
}

pub(super) fn boot_object_path(id: &Identity, name: &str, message: &Value) -> Result<String> {
    let path = match name {
        "__RestoreVersion__" => "RestoreVersion.plist".into(),
        "__SystemVersion__" => "SystemVersion.plist".into(),
        "__GlobalManifest__" => {
            let variant = match optional_name(message, "Variant")? {
                Some(variant) => variant,
                None => wire::string(&id.value, &["Info", "MacOSVariant"])?,
            };
            let class = wire::string(&id.value, &["Info", "DeviceClass"])?;
            // Prefix and suffix may be explicitly empty, unlike image names.
            let prefix = string_argument(message, "GlobalManifestPrefix")?.unwrap_or("apticket");
            let suffix = string_argument(message, "GlobalManifestSuffix")?.unwrap_or("");
            format!("Firmware/Manifests/restore/{variant}/{prefix}.{class}{suffix}.im4m")
        }
        component => id.path(component)?.into(),
    };
    crate::ipsw::validate_path(&path)?;
    Ok(path)
}

pub(super) fn image_data(
    ipsw: &mut Ipsw,
    id: &Identity,
    ticket: &Value,
    kind: &str,
    message: &Value,
) -> Result<Value> {
    let (list, image_type, key) = match kind {
        "FUDData" => ("FUDImageList", "IsFUDFirmware", "FUDImageData"),
        "EANData" => ("EANImageList", "IsEarlyAccessFirmware", "EANData"),
        _ => ("ImageList", wire::string(message, &["Arguments", "ImageType"])?, "ImageData"),
    };
    let want_list = wire::flag(message, &["Arguments", list])?;
    let image_name = optional_name(message, "ImageName")?;
    let mut names = Vec::new();
    for (name, entry) in id.manifest()? {
        if wire::flag(entry, &["Info", image_type])? {
            names.push(name.as_str());
        }
    }
    if want_list {
        return Ok(wire::dict([(
            list,
            Value::Array(names.into_iter().map(Value::from).collect()),
        )]));
    }
    if let Some(name) = image_name {
        ensure!(names.contains(&name), "requested image does not match {image_type}");
        return Ok(wire::dict([
            (key, Value::Data(ipsw.personalized(id, name, ticket)?)),
            ("ImageName", name.into()),
        ]));
    }
    Ok(wire::dict([(key, personalized_images(ipsw, id, ticket, names)?)]))
}

pub(super) fn personalized_images(
    ipsw: &mut Ipsw,
    id: &Identity,
    ticket: &Value,
    names: Vec<&str>,
) -> Result<Value> {
    let mut images = Dictionary::new();
    for name in names {
        images.insert(name.into(), Value::Data(ipsw.personalized(id, name, ticket)?));
    }
    Ok(Value::Dictionary(images))
}

pub(super) fn nor_data(
    ipsw: &mut Ipsw,
    id: &Identity,
    ticket: &Value,
    message: &Value,
) -> Result<Value> {
    let llb = id.require_component_type(b"illb")?;
    let restore_sep = id.component_by_type(b"rsep")?;
    let iboot = id.component_by_type(b"ibot")?;
    let mut names = Vec::new();
    for (name, entry) in id.manifest()? {
        let primary = wire::flag(entry, &["Info", "IsFirmwarePayload"])?;
        let secondary = wire::flag(entry, &["Info", "IsSecondaryFirmwarePayload"])?;
        let loaded = wire::flag(entry, &["Info", "IsLoadedByiBoot"])?;
        if (primary || (secondary && loaded)) && name != llb && Some(name.as_str()) != restore_sep {
            names.push(name.as_str());
        }
    }
    names.sort_by_key(|n| Some(*n) != iboot);
    let flash_v1 = wire::optional(message, &["Arguments", "FlashVersion1"])?.is_some();
    let images = if flash_v1 {
        personalized_images(ipsw, id, ticket, names)?
    } else {
        Value::Array(
            names
                .into_iter()
                .map(|name| ipsw.personalized(id, name, ticket).map(Value::Data))
                .collect::<Result<_>>()?,
        )
    };
    let mut d = Dictionary::new();
    d.insert("LlbImageData".into(), Value::Data(ipsw.personalized(id, llb, ticket)?));
    d.insert("NorImageData".into(), images);
    // SepStage1 (stg1) is also requested as a dedicated SEP patch image.
    for (component, key) in [
        (restore_sep, "RestoreSEPImageData"),
        (id.component_by_type(b"sepi")?, "SEPImageData"),
        (id.component_by_type(b"stg1")?, "SEPPatchImageData"),
    ] {
        if let Some(name) = component {
            d.insert(key.into(), Value::Data(ipsw.personalized(id, name, ticket)?));
        }
    }
    Ok(Value::Dictionary(d))
}
