//! Apple's IM4P / IMG4 envelopes, using ASN.1 headers without copying image bodies.
use anyhow::{Context, Result, ensure};
use asn1_rs::{Class, FromDer, Header, Length, Tag, ToDer};
use std::{borrow::Cow, ops::Range};
mod manifest;
pub use manifest::Manifest;

pub fn element(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = encoded_header(header(tag, data.len()));
    out.reserve(data.len());
    out.extend_from_slice(data);
    out
}

fn header(tag: u8, length: usize) -> Header<'static> {
    Header::new(
        Class::try_from(tag >> 6).expect("two-bit ASN.1 class"),
        tag & 0x20 != 0,
        Tag(u32::from(tag & 0x1f)),
        Length::Definite(length),
    )
}

fn encoded_header(header: Header<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    header
        .write_der_header(&mut out)
        .expect("encoding an ASN.1 header into memory");
    out
}

#[derive(Debug)]
pub struct Der<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub encoded: &'a [u8],
}

pub fn parse(data: &[u8]) -> Result<(Der<'_>, &[u8])> {
    let range = content_range(data)?;
    let content = data.get(range.clone()).context("truncated DER value")?;
    Ok((
        Der {
            tag: data[0],
            content,
            encoded: &data[..range.end],
        },
        &data[range.end..],
    ))
}

/// Parse the complete header even when only a prefix of the body is available.
pub(crate) fn content_range(data: &[u8]) -> Result<Range<usize>> {
    let (rest, header) =
        Header::from_der(data).map_err(|error| anyhow::anyhow!("invalid DER header: {error}"))?;
    let start = data.len() - rest.len();
    let length = header.length().definite()?;
    // Header parsing also accepts some BER spellings. Re-encoding enforces
    // minimal tag and length encodings without a second handwritten parser.
    let mut encoded = [0; 16]; // u32 tag + usize length, including their prefixes.
    let size = header.write_der_header(&mut encoded.as_mut_slice())?;
    ensure!(data[..start] == encoded[..size], "noncanonical DER header");
    let end = start.checked_add(length).context("DER length overflow")?;
    Ok(start..end)
}

fn sequence<'a>(data: &'a [u8], error: &'static str) -> Result<&'a [u8]> {
    let (value, rest) = parse(data)?;
    ensure!(value.tag == 0x30 && rest.is_empty(), error);
    Ok(value.content)
}

fn im4m_body(data: &[u8]) -> Result<&[u8]> {
    let (magic, fields) = parse(sequence(data, "invalid IM4M sequence")?)?;
    ensure!(magic.tag == 0x16 && magic.content == b"IM4M", "ticket is not IM4M");
    Ok(fields)
}

pub fn empty_local_policy() -> Vec<u8> {
    let mut fields = element(0x16, b"IM4P");
    fields.extend(element(0x16, b"lpol"));
    fields.extend(element(0x16, b"1.0"));
    fields.extend(element(0x04, &[0]));
    element(0x30, &fields)
}

pub fn personalize(payload: &[u8], ticket: &[u8]) -> Result<Vec<u8>> {
    personalized_image(None, payload.into(), ticket, &[])
}

fn personalized_image(
    tag: Option<[u8; 4]>,
    payload: Cow<'_, [u8]>,
    ticket: &[u8],
    metadata: &[u8],
) -> Result<Vec<u8>> {
    sequence(&payload, "component is not a DER sequence")?;
    let kind = im4p_type_range(&payload)?;
    im4m_body(ticket)?;
    let manifest_header = encoded_header(header(0xa0, ticket.len()));
    let magic = b"\x16\x04IMG4";
    let suffix = [manifest_header.as_slice(), ticket, metadata];
    let length = suffix
        .iter()
        .try_fold(payload.len() + magic.len(), |n, part| n.checked_add(part.len()))
        .context("IMG4 length overflow")?;
    let mut prefix = encoded_header(header(0x30, length));
    let size = length.checked_add(prefix.len()).context("IMG4 length overflow")?;
    prefix.extend_from_slice(magic);
    let offset = prefix.len();
    let mut image = match payload {
        Cow::Borrowed(bytes) => {
            let mut image = Vec::with_capacity(size);
            image.extend_from_slice(&prefix);
            image.extend_from_slice(bytes);
            image
        }
        Cow::Owned(mut bytes) => {
            // The archive reader owns this allocation. Make room for the
            // envelope without retaining a second copy of the firmware.
            bytes.try_reserve_exact(size - bytes.len())?;
            bytes.splice(..0, prefix);
            bytes
        }
    };
    if let Some(tag) = tag {
        image[offset + kind.start..offset + kind.end].copy_from_slice(&tag);
    }
    for part in suffix {
        image.extend_from_slice(part);
    }
    Ok(image)
}

fn private_property(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    let mut fields = element(0x16, name);
    fields.extend_from_slice(value);
    let sequence = element(0x30, &fields);
    let mut encoded = encoded_header(Header::new(
        Class::Private,
        true,
        Tag(u32::from_be_bytes(*name)),
        Length::Definite(sequence.len()),
    ));
    encoded.extend_from_slice(&sequence);
    encoded
}

pub(crate) fn nonce_slot(
    identity: &plist::Value,
    payload_type: Option<[u8; 4]>,
) -> Result<Option<([u8; 4], u64)>> {
    use crate::wire;
    if !wire::flag(identity, &["Info", "RequiresNonceSlot"])? {
        return Ok(None);
    }
    // DFU uses AP/SEP slots 0/2. An explicit slot takes precedence.
    let (tag, key, default) = match payload_type.as_ref() {
        Some(b"illb") => (b"anid", "ApNonceSlotID", 0),
        Some(b"sepi" | b"stg1") => (b"snid", "SepNonceSlotID", 2),
        _ => return Ok(None),
    };
    Ok(Some((*tag, wire::number_or(identity, &["Info", key], default)?)))
}

pub fn restore_info(
    tss: &plist::Value,
    component: &str,
    identity: &plist::Value,
    payload_type: Option<[u8; 4]>,
) -> Result<Option<Vec<u8>>> {
    use crate::wire;
    let mut properties = Vec::new();
    if let Some((tag, slot)) = nonce_slot(identity, payload_type)? {
        properties.extend(private_property(&tag, &slot.to_der_vec()?));
    }
    if let Some(tbm) = wire::optional(tss, &[&format!("{component}-TBM")])? {
        for name in [b"ucon", b"ucer"] {
            let key = std::str::from_utf8(name)?;
            let data = wire::get(tbm, &[key])?
                .as_data()
                .ok_or_else(|| anyhow::anyhow!("invalid TBM {key}"))?;
            properties.extend(private_property(name, &element(4, data)));
        }
    }
    if properties.is_empty() {
        return Ok(None);
    }
    let mut body = element(0x16, b"IM4R");
    body.extend(element(0x31, &properties));
    Ok(Some(element(0xa1, &element(0x30, &body))))
}

pub fn personalize_with_metadata(
    component: &str,
    payload: &[u8],
    tss: &plist::Value,
    identity: &plist::Value,
) -> Result<Vec<u8>> {
    personalize_component(component, payload.into(), tss, identity)
}

pub(crate) fn personalize_component(
    component: &str,
    payload: Cow<'_, [u8]>,
    tss: &plist::Value,
    identity: &plist::Value,
) -> Result<Vec<u8>> {
    let entry = crate::wire::optional(identity, &["Manifest", component])?;
    let tag = component_tag(component, entry)?
        .or_else(|| payload_type(&payload))
        .with_context(|| {
            format!("cannot resolve IMG4 payload type for {component}: no manifest override or valid IM4P header")
        })?;
    let info = restore_info(tss, component, identity, Some(tag))?;
    personalized_image(
        Some(tag),
        payload,
        crate::tss::ticket(tss)?,
        info.as_deref().unwrap_or_default(),
    )
}

/// An optional manifest override; missing types can be read from the IM4P file.
pub(crate) fn component_tag(
    component: &str,
    entry: Option<&plist::Value>,
) -> Result<Option<[u8; 4]>> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let Some(tag) = crate::wire::optional(entry, &["Info", "Img4PayloadType"])? else {
        return Ok(None);
    };
    let tag = tag
        .as_string()
        .filter(|tag| tag.len() == 4 && tag.is_ascii())
        .with_context(|| {
            format!("invalid {component} Info.Img4PayloadType: expected four ASCII bytes")
        })?;
    Ok(Some(tag.as_bytes().try_into()?))
}

/// Read the encoded IM4P type without requiring the payload body in memory.
pub fn payload_type(prefix: &[u8]) -> Option<[u8; 4]> {
    let offset = type_offset(prefix)?;
    prefix.get(offset..offset + 4)?.try_into().ok()
}

/// Check the DER envelope using the first block and the full ZIP entry size.
/// The caller must still check the actual stream length, CRC and digest.
pub(crate) fn check_boot_header(prefix: &[u8], length: u64, name: &str) -> Result<()> {
    let range = content_range(prefix).with_context(|| format!("invalid boot component {name}"))?;
    ensure!(
        range.end as u64 == length && payload_type(prefix).is_some(),
        "boot component {name} is not a complete IM4P payload"
    );
    Ok(())
}

/// Locate the four tag bytes from a prefix; the image body may be gigabytes long.
pub fn type_offset(prefix: &[u8]) -> Option<usize> {
    im4p_type_range(prefix).ok().map(|range| range.start)
}

fn im4p_type_range(prefix: &[u8]) -> Result<Range<usize>> {
    let range = content_range(prefix)?;
    ensure!(prefix[0] == 0x30, "component is not a DER sequence");
    let content = &prefix[range.start..range.end.min(prefix.len())];
    let (magic, fields) = parse(content)?;
    ensure!(magic.tag == 0x16 && magic.content == b"IM4P", "component is not an IM4P payload");
    let (kind, _) = parse(fields)?;
    ensure!(
        kind.tag == 0x16 && kind.content.len() == 4 && kind.content.is_ascii(),
        "invalid IM4P type"
    );
    let end = range.start + magic.encoded.len() + kind.encoded.len();
    Ok(end - 4..end)
}
