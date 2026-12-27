//! Component digest inputs shared by in-memory reads and archive streaming.
use crate::{checksum::hasher, firmware, img4, wire};
use anyhow::{Context, Result, ensure};
use sha2::digest::DynDigest;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum DigestInput {
    File,
    Retag([u8; 4]),
}

impl DigestInput {
    pub(super) fn file_inputs(
        payload: Option<[u8; 4]>,
        tag: Option<[u8; 4]>,
    ) -> impl Iterator<Item = Self> {
        let retag = tag.filter(|&tag| payload.is_some_and(|current| current != tag));
        std::iter::once(Self::File).chain(retag.map(Self::Retag))
    }

    pub(super) fn update(self, hash: &mut dyn DynDigest, data: &[u8], position: u64) {
        if position == 0
            && let Self::Retag(tag) = self
            && let Some(offset) = img4::type_offset(data)
        {
            hash.update(&data[..offset]);
            hash.update(&tag);
            hash.update(&data[offset + 4..]);
        } else {
            hash.update(data);
        }
    }

    fn matches(self, data: &[u8], expected: &[u8]) -> Result<bool> {
        let mut hash = hasher(expected.len())
            .with_context(|| format!("unsupported component digest size {}", expected.len()))?;
        self.update(hash.as_mut(), data, 0);
        Ok(hash.finalize().as_ref() == expected)
    }
}

/// Validate container indexes even when the complete file matches. In memory,
/// each nested payload is already a slice, so it needs no streaming state.
pub(super) fn matches_component(
    data: &[u8],
    tag: Option<[u8; 4]>,
    expected: &[u8],
) -> Result<bool> {
    let ranges = firmware::payload_ranges(data, data.len() as u64)?;
    for input in DigestInput::file_inputs(img4::payload_type(data), tag) {
        if input.matches(data, expected)? {
            return Ok(true);
        }
    }
    for range in ranges {
        let payload = &data[range.start as usize..range.end as usize];
        if DigestInput::File.matches(payload, expected)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn verify_digest(data: &[u8], expected: &[u8]) -> Result<()> {
    ensure!(DigestInput::File.matches(data, expected)?, "digest verification failed");
    Ok(())
}

const SE_FIELDS: [&str; 2] = ["DevelopmentUpdatePayloadHash", "ProductionUpdatePayloadHash"];

/// SE firmware v1 carries two records, development followed by production.
/// Each manifest hash measures the complete DER-encoded UPLD in its own record.
#[derive(Default)]
pub(super) struct SeHashes([Option<[u8; 32]>; 2]);

impl SeHashes {
    pub(super) fn include(
        &mut self,
        name: &str,
        entry: &plist::Value,
    ) -> Result<Vec<&'static str>> {
        let mut fields = Vec::new();
        if name == "SE,UpdatePayload" {
            for (slot, key) in self.0.iter_mut().zip(SE_FIELDS) {
                if let Some(value) = wire::optional(entry, &[key])? {
                    let hash = value
                        .as_data()
                        .and_then(|b| b.try_into().ok())
                        .with_context(|| format!("invalid {key}, expected a SHA-256 digest"))?;
                    ensure!(
                        slot.is_none_or(|old| old == hash),
                        "conflicting {key} for shared SE firmware"
                    );
                    *slot = Some(hash);
                    fields.push(key);
                }
            }
        }
        Ok(fields)
    }

    pub(super) fn len(&self) -> usize {
        self.0.iter().flatten().count()
    }

    /// False means the first block did not contain both complete UPLDs.
    /// The caller must retry with the full bounded bundle in that case.
    pub(super) fn verify_prefix(&self, bytes: &[u8], length: u64) -> Result<bool> {
        if self.len() == 0 {
            return Ok(true);
        }
        let tail = usize::try_from(length)?
            .checked_sub(bytes.len())
            .context("oversized SE firmware")?;
        let records = match se_records(bytes, tail) {
            Err(_) if tail != 0 => return Ok(false),
            result => result?,
        };
        for ((hash, key), encoded) in self.0.iter().zip(SE_FIELDS).zip(records) {
            if let Some(hash) = hash {
                verify_digest(encoded, hash).with_context(|| format!("{key} digest mismatch"))?;
            }
        }
        Ok(true)
    }

    pub(super) fn verify(&self, bytes: &[u8]) -> Result<()> {
        self.verify_prefix(bytes, bytes.len() as u64).map(drop)
    }
}

// Only the trailing production payloads may extend past the prefix. Check
// their DER bounds against the full file size without buffering their body.
fn se_records(bytes: &[u8], tail: usize) -> Result<[&[u8]; 2]> {
    fn sequence(data: &[u8], tail: usize) -> Result<&[u8]> {
        let range = img4::content_range(data)?;
        ensure!(data[0] == 0x30 && range.end == data.len() + tail, "invalid SE firmware sequence");
        Ok(&data[range.start..])
    }
    fn upld(record: &[u8], tail: usize) -> Result<&[u8]> {
        let mut fields = sequence(record, tail)?;
        for tag in [2, 4, 0x16] {
            let (field, rest) = img4::parse(fields)?;
            ensure!(field.tag == tag, "invalid SE record header");
            fields = rest;
        }
        let (upld, payloads) = img4::parse(fields)?;
        let (magic, _) = img4::parse(upld.content)?;
        ensure!(
            upld.tag == 0x30 && magic.tag == 0x16 && magic.content == b"UPLD",
            "missing SE UPLD"
        );
        sequence(payloads, tail)?;
        Ok(upld.encoded)
    }
    let (version, updates) = img4::parse(sequence(bytes, tail)?)?;
    ensure!(version.tag == 2 && version.content == [1], "unsupported SE firmware version");
    let (dev, prod) = img4::parse(sequence(updates, tail)?)?;
    Ok([upld(dev.encoded, 0)?, upld(prod, tail)?])
}
