//! Component digest inputs shared by in-memory reads and archive streaming.
use crate::{checksum::hasher, firmware, img4};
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
