//! Collect manifest requirements, stream ZIP entries and report verified digests.
use super::{
    Ipsw, component_digest, component_path,
    digest::DigestInput,
    identity::{FileTypes, component_type, manifest_location},
    stream::read_chunk,
};
use crate::{aea, checksum::hasher, firmware, img4, wire};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::digest::DynDigest;
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io::{Read, Seek, SeekFrom, Write},
};

const NO_DIGEST: &str = "BuildManifest declares no digest";

#[derive(Debug, Default, Serialize)]
pub struct Verification {
    pub entries: usize,
    pub uncompressed_bytes: u64,
    pub manifest_digests: usize,
    pub archive_checksum_verified: bool,
    pub aea_content_digests_not_checked: Vec<String>,
    pub files: Vec<FileVerification>,
    pub components: Vec<ComponentVerification>,
    pub im4m_manifests: Vec<ManifestVerification>,
    pub apple_signature_verified: bool,
}

#[derive(Debug, Serialize)]
pub struct FileVerification {
    pub path: String,
    pub bytes: u64,
    pub manifest_digests: usize,
    pub crc_only: bool,
    pub skipped_checks: Vec<String>,
    pub aea: Option<aea::Verification>,
}

#[derive(Debug, Serialize)]
pub struct ComponentVerification {
    pub identity_index: usize,
    pub component: String,
    pub path: String,
    pub algorithm: Option<&'static str>,
    pub digest_verified: bool,
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ManifestVerification {
    pub path: String,
    pub identity_indexes: Vec<usize>,
    /// Minimum number verified across matching identities.
    pub verified_digests: usize,
    /// Types unmapped in at least one matching identity.
    pub unmapped_payload_types: Vec<String>,
    pub signature_verified: bool,
    pub skipped_reason: Option<String>,
}

#[derive(Hash, PartialEq, Eq)]
struct ComponentDigest {
    tag: Option<[u8; 4]>,
    expected: Vec<u8>,
}

/// Each component keeps its own declared digest input when paths are shared.
#[derive(Default)]
struct EntryDigests {
    components: HashSet<ComponentDigest>,
}

struct EntryVerification {
    digests: usize,
    aea: Option<aea::Verification>,
    payload_type: Option<[u8; 4]>,
}

impl Verification {
    fn record_file(
        &mut self,
        path: String,
        bytes: u64,
        requirements: Option<&EntryDigests>,
        verified: EntryVerification,
    ) -> Result<()> {
        self.manifest_digests += verified.digests;
        self.uncompressed_bytes =
            self.uncompressed_bytes.checked_add(bytes).context("IPSW size overflow")?;
        let mut skipped_checks = Vec::new();
        let aea = verified.aea.as_ref();
        match requirements {
            None => skipped_checks.push("file is not referenced by BuildManifest".into()),
            Some(entry) if entry.components.is_empty() => skipped_checks.push(NO_DIGEST.into()),
            Some(_) if aea.is_some_and(|aea| !aea.content_verified) => {
                self.aea_content_digests_not_checked.push(path.clone());
            }
            Some(_) => {}
        }
        if let Some(reason) = aea.and_then(|aea| aea.skipped_reason.clone()) {
            skipped_checks.push(reason);
        }
        self.files.push(FileVerification {
            path,
            bytes,
            manifest_digests: verified.digests,
            crc_only: verified.digests == 0 && !aea.is_some_and(|aea| aea.integrity_verified),
            skipped_checks,
            aea: verified.aea,
        });
        Ok(())
    }

    fn finish_components(&mut self) {
        let deferred: HashSet<_> = self.aea_content_digests_not_checked.iter().collect();
        for component in &mut self.components {
            if component.algorithm.is_none() {
                component.skipped_reason = Some(NO_DIGEST.into());
            } else if deferred.contains(&component.path) {
                component.skipped_reason =
                    Some("AEA plaintext digest not checked; see file report".into());
            } else {
                component.digest_verified = true;
            }
        }
    }
}

impl Ipsw {
    /// Collect verification requirements once, keeping the original identity order for reports.
    fn manifest_digests(
        &self,
        components: &mut Vec<ComponentVerification>,
    ) -> Result<HashMap<String, EntryDigests>> {
        let mut entries: HashMap<String, EntryDigests> = HashMap::new();
        for (index, value) in self.identity_values() {
            for (name, entry) in wire::dictionary_at(value, &["Manifest"])? {
                let tag = img4::component_tag(name, Some(entry))?;
                let digest = component_digest(entry)
                    .with_context(|| format!("checking manifest component {name}"))?;
                let Some(path) = component_path(entry)
                    .with_context(|| format!("invalid manifest component {name}"))?
                else {
                    continue;
                };
                ensure!(self.contains(path), "missing manifest component {path}");
                components.push(ComponentVerification {
                    identity_index: index,
                    component: name.clone(),
                    path: path.into(),
                    algorithm: digest.map(|digest| match digest.len() {
                        20 => "sha1",
                        32 => "sha256",
                        _ => "sha384",
                    }),
                    digest_verified: false,
                    skipped_reason: None,
                });
                let requirements = entries.entry(path.into()).or_default();
                if let Some(digest) = digest {
                    requirements
                        .components
                        .insert(ComponentDigest { tag, expected: digest.to_vec() });
                }
            }
        }
        Ok(entries)
    }

    /// Exhaust every ZIP stream (including CRC validation) with bounded memory.
    pub fn verify_all_with_options(&mut self, options: &aea::Options) -> Result<Verification> {
        let no_digests = EntryDigests::default();
        let mut report = Verification {
            entries: self.archive.len(),
            ..Default::default()
        };
        let requirements = self.manifest_digests(&mut report.components)?;
        let mut types = FileTypes::new();
        let mut tickets = Vec::new();
        let mut buffer = vec![0; 2 * 1024 * 1024];
        for index in 0..self.archive.len() {
            crate::progress::check_cancelled()?;
            let mut entry = self.archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            let length = entry.size();
            let required = requirements.get(&name);
            let verified = required.unwrap_or(&no_digests).verify(
                &mut entry,
                &name,
                length,
                &mut buffer,
                options,
            )?;
            types.insert(name.clone(), verified.payload_type);
            if name.starts_with("Firmware/Manifests/restore/") && name.ends_with(".im4m") {
                tickets.push(name.clone());
            }
            crate::log!(
                Debug,
                "ipsw:verify",
                "{}/{}: {} ({} MiB)",
                index + 1,
                report.entries,
                name,
                length / 1_048_576,
            );
            report.record_file(name, length, required, verified)?;
        }
        report.finish_components();
        for path in tickets {
            report.im4m_manifests.push(self.verify_embedded_manifest(&path, &types)?);
        }
        Ok(report)
    }

    fn verify_embedded_manifest(
        &mut self,
        path: &str,
        types: &FileTypes,
    ) -> Result<ManifestVerification> {
        let bytes = self.read_limited(path, super::MAX_IM4M)?;
        let ticket = img4::Manifest::parse(&bytes)
            .with_context(|| format!("parsing embedded IM4M {path}"))?;
        ticket.number(b"CHIP")?.context("embedded IM4M has no CHIP")?;
        ticket.number(b"BORD")?.context("embedded IM4M has no BORD")?;
        let digests = ticket.digests()?;
        let mut report = ManifestVerification { path: path.into(), ..Default::default() };
        let mut parts = path.rsplit('/');
        let basename = parts.next().context("invalid IM4M path")?;
        let variant = parts.next().context("invalid IM4M variant")?;
        let mut candidate = false;
        let mut matching_hardware = false;
        let mut mapped = false;
        for (index, value) in self.identity_values() {
            let (declared_variant, class) = manifest_location(value)?;
            if !basename.starts_with(&format!("apticket.{class}.")) || declared_variant != variant {
                continue;
            }
            candidate = true;
            // Build identities require both IDs; generic AP requests may omit them.
            wire::get(value, &["ApChipID"])?;
            wire::get(value, &["ApBoardID"])?;
            if ticket.check_hardware(value).is_err() {
                continue;
            }
            matching_hardware = true;
            if digests.is_empty() {
                continue;
            }
            // A shared tag matches if any component with that tag has the
            // ticket's digest. Count it once, independent of manifest order.
            let mut matches = HashMap::new();
            for (name, entry) in wire::dictionary_at(value, &["Manifest"])? {
                if let Some(tag) = component_type(name, entry, types)?
                    && let Some(&actual) = digests.get(&tag)
                    && let Some(expected) = component_digest(entry)?
                {
                    *matches.entry(tag).or_insert(false) |= actual == expected;
                }
            }
            if matches.is_empty() {
                continue;
            }
            mapped = true;
            if matches.values().any(|matched| !matched) {
                continue;
            }
            report.verified_digests = if report.identity_indexes.is_empty() {
                matches.len()
            } else {
                report.verified_digests.min(matches.len())
            };
            report.identity_indexes.push(index);
            for tag in digests.keys() {
                if !matches.contains_key(tag) {
                    report
                        .unmapped_payload_types
                        .push(String::from_utf8_lossy(tag).into_owned());
                }
            }
        }
        report.unmapped_payload_types.sort_unstable();
        report.unmapped_payload_types.dedup();
        if !candidate {
            report.skipped_reason =
                Some("embedded IM4M path does not select a supported identity".into());
        } else {
            ensure!(matching_hardware, "embedded IM4M hardware mismatch: {path}");
            if digests.is_empty() {
                report.skipped_reason = Some("embedded IM4M contains no component digests".into());
            } else if report.identity_indexes.is_empty() {
                // Distinguish an unsupported namespace from a known digest mismatch.
                ensure!(!mapped, "embedded IM4M digest mismatch: {path}");
                report.unmapped_payload_types = digests
                    .keys()
                    .map(|tag| String::from_utf8_lossy(tag).into_owned())
                    .collect();
                report.skipped_reason =
                    Some("embedded IM4M namespace has no mapped manifest digests".into());
            }
        }
        Ok(report)
    }
}

// All digest algorithms see the same bytes in one pass over each nested payload.
type Hashers = HashMap<usize, Box<dyn DynDigest>>;

fn hash_payload(
    file: &mut std::fs::File,
    range: std::ops::Range<u64>,
    hashes: &mut Hashers,
    buffer: &mut [u8],
    name: &str,
) -> Result<()> {
    file.seek(SeekFrom::Start(range.start))?;
    let mut remaining = range.end - range.start;
    while remaining > 0 {
        let size = remaining.min(buffer.len() as u64) as usize;
        let n = read_chunk(file, &mut buffer[..size])?;
        ensure!(n != 0, "truncated firmware payload in {name}");
        for hash in hashes.values_mut() {
            hash.update(&buffer[..n]);
        }
        remaining -= n as u64;
    }
    Ok(())
}

struct ProgressReader<R> {
    inner: R,
    progress: crate::progress::Progress,
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        crate::progress::check_cancelled()?;
        let size = self.inner.read(buffer)?;
        self.progress.advance(size as u64);
        Ok(size)
    }
}

impl EntryDigests {
    fn hashers(&self) -> Result<Hashers> {
        let mut hashes = HashMap::new();
        for component in &self.components {
            let size = component.expected.len();
            if let Entry::Vacant(slot) = hashes.entry(size) {
                slot.insert(hasher(size).context("unsupported manifest digest size")?);
            }
        }
        Ok(hashes)
    }

    fn verify_aea(
        &self,
        mut measured: ProgressReader<impl Read>,
        name: &str,
        length: u64,
        options: &aea::Options,
    ) -> Result<EntryVerification> {
        let mut hashes = self.hashers()?;
        let report = aea::verify(&mut measured, length, options, |data| {
            for hash in hashes.values_mut() {
                hash.update(data);
            }
            Ok(())
        })
        .with_context(|| format!("checking AEA entry {name}"))?;
        // Missing keys and unsupported profiles still require reading to
        // EOF, so ZIP CRC and length checks cover the entire stored entry.
        std::io::copy(&mut measured, &mut std::io::sink())
            .with_context(|| format!("checking ZIP entry {name}"))?;
        ensure!(measured.progress.completed() == length, "truncated ZIP entry {name}");
        if report.content_verified {
            let actual: HashSet<_> = hashes.into_values().map(|hash| hash.finalize()).collect();
            for component in &self.components {
                ensure!(
                    actual.contains(component.expected.as_slice()),
                    "AEA plaintext manifest digest mismatch: {name}"
                );
            }
        }
        measured.progress.finish();
        Ok(EntryVerification {
            digests: if report.content_verified {
                self.components.len()
            } else {
                0
            },
            aea: Some(report),
            payload_type: None,
        })
    }

    fn verify(
        &self,
        reader: &mut impl Read,
        name: &str,
        length: u64,
        buffer: &mut [u8],
        options: &aea::Options,
    ) -> Result<EntryVerification> {
        let mut progress =
            crate::progress::Progress::new(format!("Verifying {name}"), Some(length), 0);
        let mut n =
            read_chunk(reader, buffer).with_context(|| format!("checking ZIP entry {name}"))?;
        if buffer[..n].starts_with(b"AEA1") {
            let inner = buffer[..n].chain(reader);
            return self.verify_aea(ProgressReader { inner, progress }, name, length, options);
        }
        let mut bundle =
            (!self.components.is_empty() && firmware::plist_prefix(&buffer[..n])).then(Vec::new);
        ensure!(
            bundle.is_none() || length <= firmware::MAX_PLIST_BUNDLE,
            "plist payload bundle exceeds memory limit: {name}"
        );
        // ZIP readers cannot seek into deflated entries. Retain only firmware
        // containers on disk so nested indexes can be read at any file offset.
        let mut container = if firmware::container_prefix(&buffer[..n]) {
            crate::storage::require(&std::env::temp_dir(), length)?;
            Some(tempfile::tempfile()?)
        } else {
            None
        };
        let payload_type = img4::payload_type(&buffer[..n]);
        let mut hashes = HashMap::new();
        for component in &self.components {
            let size = component.expected.len();
            for input in DigestInput::file_inputs(payload_type, component.tag) {
                if let Entry::Vacant(slot) = hashes.entry((size, input)) {
                    slot.insert(hasher(size).context("unsupported manifest digest size")?);
                }
            }
        }
        while n != 0 {
            if let Some(file) = &mut container {
                file.write_all(&buffer[..n])?;
            }
            if let Some(bytes) = &mut bundle {
                ensure!(
                    bytes.len() as u64 + n as u64 <= firmware::MAX_PLIST_BUNDLE,
                    "plist payload bundle exceeds memory limit: {name}"
                );
                bytes.extend_from_slice(&buffer[..n]);
            }
            for ((_, input), hash) in &mut hashes {
                input.update(hash.as_mut(), &buffer[..n], progress.completed());
            }
            progress.advance(n as u64);
            n = read_chunk(reader, buffer).with_context(|| format!("checking ZIP entry {name}"))?;
        }
        ensure!(progress.completed() == length, "truncated ZIP entry {name}");
        let actual: HashMap<_, _> =
            hashes.into_iter().map(|(key, hash)| (key, hash.finalize())).collect();
        // Verify all payload records even when an outer-file digest matches.
        let mut payloads = bundle
            .as_deref()
            .map(firmware::verify_plist_bundle)
            .transpose()
            .with_context(|| format!("checking payload bundle {name}"))?
            .unwrap_or_default();
        if let Some(file) = &mut container {
            let mut hashes = self.hashers()?;
            for range in firmware::payload_ranges_from(file, length)? {
                if hashes.is_empty() {
                    break;
                }
                hash_payload(file, range, &mut hashes, buffer, name)?;
                payloads.extend(hashes.values_mut().map(|hash| hash.finalize_reset().into_vec()));
            }
        }
        for component in &self.components {
            let expected = &component.expected;
            let matches = DigestInput::file_inputs(payload_type, component.tag)
                .any(|input| actual[&(expected.len(), input)].as_ref() == expected);
            ensure!(
                matches || payloads.contains(expected),
                "manifest digest mismatch: {name}: digest verification failed"
            );
        }
        progress.finish();
        Ok(EntryVerification {
            payload_type,
            digests: self.components.len(),
            aea: None,
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/ipsw/verify.rs"]
mod tests;
