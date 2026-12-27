//! Container parsing and payload digest validation, independent of device names.
use anyhow::{Context, Result, ensure};
use plist::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::{Cursor, Read, Seek, SeekFrom},
    ops::Range,
};

// Bound the uncompressed bundle before parsing or buffering it.
pub(crate) const MAX_BUNDLE: u64 = 256 * 1024 * 1024;

pub(crate) fn plist_prefix(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes).trim_ascii_start();
    bytes.starts_with(b"bplist00") || bytes.starts_with(b"<?xml") || bytes.starts_with(b"<plist")
}

/// Verify every payload record once and return the digests of the verified records.
/// Callers can match several manifest requirements without parsing the bundle again.
pub(crate) fn verify_plist_bundle(bytes: &[u8]) -> Result<HashSet<Vec<u8>>> {
    if !plist_prefix(bytes) {
        return Ok(HashSet::new());
    }
    ensure!(bytes.len() as u64 <= MAX_BUNDLE, "plist payload bundle exceeds memory limit");
    let value = crate::wire::decode_plist(bytes).context("reading plist payload bundle")?;
    let mut digests = HashSet::new();
    verify_plist_node(&value, 0, &mut digests)?;
    Ok(digests)
}

fn verify_plist_node(value: &Value, depth: usize, digests: &mut HashSet<Vec<u8>>) -> Result<()> {
    ensure!(depth <= 32, "plist payload bundle nested too deeply");
    if let Some(fields) = value.as_dictionary() {
        if let Some(payload) = fields.get("Payload") {
            let payload = payload.as_data().context("invalid bundle Payload")?;
            let digest = fields
                .get("Digest")
                .and_then(Value::as_data)
                .context("bundle payload has no data Digest")?;
            verify_bundle_payload(payload, digest)?;
            digests.insert(digest.to_vec());
        }
        for (name, child) in fields {
            if name != "Payload" {
                verify_plist_node(child, depth + 1, digests)
                    .with_context(|| format!("checking bundle field {name}"))?;
            }
        }
    } else if let Some(values) = value.as_array() {
        for child in values {
            verify_plist_node(child, depth + 1, digests)?;
        }
    }
    Ok(())
}

fn verify_bundle_payload(payload: &[u8], digest: &[u8]) -> Result<()> {
    if crate::ipsw::verify_digest(payload, digest).is_ok() {
        return Ok(());
    }
    // DP855 flash-image format: two big-endian lengths, code and data banks.
    // These offsets define the format, not a model/controller selection table.
    if payload.len() == 0xf000 && digest.len() == 32 {
        let code = u32::from_be_bytes(payload[..4].try_into()?) as usize;
        let data = u32::from_be_bytes(payload[4..8].try_into()?) as usize;
        if (1..=0x8000).contains(&code) && (1..=0x6000).contains(&data) {
            let mut hash = Sha256::new();
            hash.update(&payload[..8]);
            hash.update(&payload[0x1000..0x1000 + code]);
            hash.update(&payload[0x9000..0x9000 + data]);
            if hash.finalize().as_slice() == digest {
                return Ok(());
            }
        }
    }
    anyhow::bail!("bundle payload digest mismatch or unsupported digest format")
}

pub(crate) struct Payload {
    pub(crate) range: Range<u64>,
    pub(crate) tag: Option<[u8; 4]>,
}

fn ftab_index(rows: &[u8], index_end: u64, length: u64) -> Result<Vec<Payload>> {
    let mut entries = Vec::with_capacity(rows.len() / 16);
    let mut tags = HashSet::new();
    for row in rows.as_chunks::<16>().0 {
        let tag: [u8; 4] = row[..4].try_into()?;
        let offset = u64::from(u32::from_le_bytes(row[4..8].try_into()?));
        let size = u64::from(u32::from_le_bytes(row[8..12].try_into()?));
        ensure!(
            offset >= index_end && offset + size <= length && tags.insert(tag),
            "invalid or duplicate FTAB entry"
        );
        entries.push(Payload {
            range: offset..offset + size,
            tag: Some(tag),
        });
    }
    Ok(entries)
}

/// Byte ranges hashed by BuildManifest inside FTAB and UARP containers.
/// Only the index must be present in `prefix`; payloads can be streamed later.
pub fn payload_ranges(prefix: &[u8], length: u64) -> Result<Vec<Range<u64>>> {
    ensure!(prefix.len() as u64 <= length, "firmware prefix exceeds file length");
    Ok(payloads_inner(&mut Cursor::new(prefix), 0, length, prefix.len() as u64, 0)?
        .into_iter()
        .map(|p| p.range)
        .collect())
}

/// A single range can be hashed during inflation only if the prefix also
/// covers its header. A later FTAB or UARP child would require another pass.
pub(crate) fn single_payload(prefix: &[u8], length: u64) -> Option<Range<u64>> {
    let ranges = payload_ranges(prefix, length).ok()?;
    let [range] = ranges.as_slice() else {
        return None;
    };
    (range.start + 48 <= prefix.len() as u64).then(|| range.clone())
}

fn is_ftab(prefix: &[u8]) -> bool {
    prefix.get(36..40) == Some(b"ftab")
}

fn is_uarp(prefix: &[u8]) -> bool {
    matches!(prefix.get(..8), Some([0, 0, 0, 2 | 3, 0, 0, 0, 44]))
}

pub(crate) fn container_prefix(prefix: &[u8]) -> bool {
    is_ftab(prefix) || is_uarp(prefix)
}

/// Read only bounded indexes at their actual offsets, including late children.
pub(crate) fn payloads_from(reader: &mut (impl Read + Seek), length: u64) -> Result<Vec<Payload>> {
    payloads_inner(reader, 0, length, length, 0)
}

fn read_index(reader: &mut (impl Read + Seek), offset: u64, size: usize) -> Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).context("truncated firmware index")?;
    Ok(bytes)
}

fn payloads_inner(
    reader: &mut (impl Read + Seek),
    base: u64,
    length: u64,
    available: u64,
    depth: usize,
) -> Result<Vec<Payload>> {
    ensure!(depth <= 4, "firmware containers nested too deeply");
    let prefix =
        read_index(reader, base, length.min(available.saturating_sub(base)).min(48) as usize)?;
    let (entries, label) = if is_ftab(&prefix) {
        ensure!(prefix.len() >= 48, "truncated FTAB header");
        let count = u32::from_le_bytes(prefix[40..44].try_into()?) as usize;
        ensure!(count <= 65536, "too many FTAB entries");
        let end = 48 + (count * 16) as u64;
        ensure!(end <= length, "FTAB index outside file");
        let rows = read_index(reader, base + 48, count * 16)?;
        (ftab_index(&rows, end, length)?, "FTAB entries")
    } else if is_uarp(&prefix) {
        ensure!(prefix.len() >= 44, "truncated UARP header");
        let start = u64::from(u32::from_be_bytes(prefix[36..40].try_into()?));
        let size = u32::from_be_bytes(prefix[40..44].try_into()?) as usize;
        let end = start + size as u64;
        ensure!(start >= 44 && end <= length && size <= 1024 * 1024, "invalid UARP index");
        ensure!(base + end <= available, "truncated firmware index");
        let rows = read_index(reader, base + start, size)?;
        (uarp_index(&rows, end, length)?, "UARP payloads")
    } else {
        return Ok(Vec::new());
    };
    // Validate disjoint ranges without changing the order used for measurement.
    let mut ordered: Vec<_> = entries.iter().map(|entry| &entry.range).collect();
    ordered.sort_unstable_by_key(|range| (range.start, range.end));
    ensure!(ordered.windows(2).all(|pair| pair[0].end <= pair[1].start), "overlapping {label}");
    let mut payloads = entries;
    // RT15 UARP v3 wraps an FTAB in its FIRM payload. Its manifest digests
    // describe rkos/cphy entries inside that table, plus the separate RRKO.
    for i in 0..payloads.len() {
        let range = payloads[i].range.clone();
        // Centauri's 2ftb describes device memory, not a nested on-disk container.
        if payloads[i].tag != Some(*b"2ftb") && base + range.start < available {
            for child in payloads_inner(
                reader,
                base + range.start,
                range.end - range.start,
                available,
                depth + 1,
            )? {
                ensure!(payloads.len() < 65536, "too many nested firmware payloads");
                // Nested FTAB tags belong to their own namespace.
                payloads.push(Payload {
                    range: range.start + child.range.start..range.start + child.range.end,
                    tag: None,
                });
            }
        }
    }
    Ok(payloads)
}

/// Consume one variable-length UARP index row and decode its payload range.
pub(crate) fn take_uarp_row<'a>(rows: &mut &'a [u8]) -> Result<(&'a [u8], Range<u64>)> {
    ensure!(rows.len() >= 40, "truncated UARP row");
    let size = u32::from_be_bytes(rows[..4].try_into()?) as usize;
    ensure!(size >= 40 && size <= rows.len(), "invalid UARP row length");
    let (row, rest) = rows.split_at(size);
    *rows = rest;
    let offset = u64::from(u32::from_be_bytes(row[32..36].try_into()?));
    let length = u64::from(u32::from_be_bytes(row[36..40].try_into()?));
    Ok((row, offset..offset + length))
}

fn uarp_index(mut rows: &[u8], index_end: u64, length: u64) -> Result<Vec<Payload>> {
    let mut entries = Vec::new();
    while !rows.is_empty() {
        let (_, range) = take_uarp_row(&mut rows)?;
        ensure!(range.start >= index_end && range.end <= length, "UARP payload outside file");
        entries.push(Payload { range, tag: None });
    }
    Ok(entries)
}

#[cfg(test)]
#[path = "../../tests/unit/firmware/containers.rs"]
mod tests;
