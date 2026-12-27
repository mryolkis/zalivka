//! Collect manifest requirements, stream ZIP entries and report verified digests.
mod manifests;

use super::{
    Ipsw, component_digest, component_path,
    digest::{DigestInput, SeHashes},
    identity::FileTypes,
    stream::{STREAM_CHUNK, read_chunk, read_prefetched},
};
use crate::{aea, checksum::hasher, firmware, img4, wire};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::digest::DynDigest;
use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    io::{Cursor, Read, Seek, SeekFrom, Write},
};

const NO_DIGEST: &str = "BuildManifest declares no digest";

#[derive(Debug, Default, Serialize)]
pub struct Verification {
    pub firmware: super::FirmwareInfo,
    pub entries: usize,
    pub uncompressed_bytes: u64,
    pub manifest_digests: usize,
    pub archive_checksum_verified: bool,
    pub archive_checksum: Option<String>,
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

impl FileVerification {
    pub fn incomplete(&self) -> bool {
        self.crc_only || !self.skipped_checks.is_empty()
    }
}

#[derive(Debug, Serialize)]
pub struct ComponentVerification {
    pub identity_index: usize,
    pub component: String,
    pub path: String,
    pub algorithm: Option<&'static str>,
    /// Named UPLD hashes cover internal records, not the whole .sefw file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub update_payload_hashes: Vec<&'static str>,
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
    se: SeHashes,
    wireless: bool,
}

#[derive(Clone, Copy)]
enum EntrySource<'a> {
    Boot(&'a str),
    Stored {
        archive: &'a super::ArchiveSource,
        offset: u64,
        crc: u32,
    },
}

type FtabDigests = Vec<([u8; 4], Box<[u8]>)>;

struct EntryVerification {
    digests: usize,
    aea: Option<aea::Verification>,
    payload_type: Option<[u8; 4]>,
    ftab: FtabDigests,
}

impl EntryVerification {
    fn into_file(
        self,
        path: String,
        bytes: u64,
        requirements: Option<&EntryDigests>,
    ) -> FileVerification {
        let mut skipped_checks = Vec::new();
        match requirements {
            None => skipped_checks.push("file is not referenced by BuildManifest".into()),
            Some(entry) if entry.components.is_empty() && entry.se.len() == 0 => {
                skipped_checks.push(NO_DIGEST.into())
            }
            Some(_) => {}
        }
        if let Some(reason) = self.aea.as_ref().and_then(|aea| aea.skipped_reason.clone()) {
            skipped_checks.push(reason);
        }
        FileVerification {
            path,
            bytes,
            manifest_digests: self.digests,
            crc_only: self.digests == 0
                && !self.aea.as_ref().is_some_and(|aea| aea.integrity_verified),
            skipped_checks,
            aea: self.aea,
        }
    }
}

impl Verification {
    pub fn crc_only_files(&self) -> usize {
        self.files.iter().filter(|file| file.crc_only).count()
    }

    /// Also count encrypted files with no digest in BuildManifest.
    pub fn unchecked_aea_files(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.aea.as_ref().is_some_and(|aea| !aea.content_verified))
            .count()
    }

    pub fn incomplete_im4m(&self) -> usize {
        self.im4m_manifests
            .iter()
            .filter(|ticket| {
                ticket.skipped_reason.is_some() || !ticket.unmapped_payload_types.is_empty()
            })
            .count()
    }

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
        if requirements.is_some_and(|entry| !entry.components.is_empty())
            && verified.aea.as_ref().is_some_and(|aea| !aea.content_verified)
        {
            self.aea_content_digests_not_checked.push(path.clone());
        }
        self.files.push(verified.into_file(path, bytes, requirements));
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
    /// Validate each boot file once, including all manifest aliases. The upload
    /// later needs an owned image, but preflight only needs one streaming block.
    pub(crate) fn verify_boot_components<'a>(
        &mut self,
        id: &'a super::Identity,
        components: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        let mut files: BTreeMap<&str, (Vec<&str>, EntryDigests)> = BTreeMap::new();
        for name in components {
            let entry = wire::get(&id.value, &["Manifest", name])?;
            let expected = component_digest(entry)?.with_context(|| {
                format!("strict restore requires a nonempty boot component Digest for {name}")
            })?;
            let (names, requirements) = files.entry(id.path(name)?).or_default();
            names.push(name);
            requirements.se.include(name, entry)?;
            requirements.components.insert(ComponentDigest {
                tag: id.entry_type(name, entry)?,
                expected: expected.to_vec(),
            });
        }
        let mut buffer = vec![0; 1024 * 1024];
        for (path, (names, requirements)) in files {
            crate::progress::check_cancelled()?;
            crate::log!(Trace, "ipsw:read", "{path}");
            let mut entry = self.archive.by_name(path)?;
            let length = entry.size();
            ensure!(length <= super::MAX_COMPONENT, "boot component exceeds memory limit: {path}");
            requirements.verify(
                &mut entry,
                path,
                length,
                &mut buffer,
                &mut aea::Options::default().keys(),
                Some(EntrySource::Boot(&names.join(", "))),
            )?;
        }
        Ok(())
    }

    /// Collect verification requirements once, keeping the original identity order for reports.
    fn manifest_digests(
        &self,
        components: &mut Vec<ComponentVerification>,
    ) -> Result<HashMap<String, EntryDigests>> {
        let mut entries: HashMap<String, EntryDigests> = HashMap::new();
        for (index, value) in self.identity_values() {
            crate::progress::check_cancelled()?;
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
                let requirements = entries.entry(path.into()).or_default();
                requirements.wireless |= name.starts_with("Wireless1,");
                let update_payload_hashes = requirements.se.include(name, entry)?;
                components.push(ComponentVerification {
                    identity_index: index,
                    component: name.clone(),
                    path: path.into(),
                    algorithm: digest
                        .map(|digest| match digest.len() {
                            20 => "sha1",
                            32 => "sha256",
                            _ => "sha384",
                        })
                        .or_else(|| (!update_payload_hashes.is_empty()).then_some("sha256")),
                    update_payload_hashes,
                    digest_verified: false,
                    skipped_reason: None,
                });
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
        let mut keys = options.keys();
        let no_digests = EntryDigests::default();
        let mut report = Verification {
            firmware: self.firmware_info()?,
            entries: self.archive.len(),
            files: Vec::with_capacity(self.archive.len()),
            ..Default::default()
        };
        let requirements = self.manifest_digests(&mut report.components)?;
        if crate::progress::active() {
            crate::progress::Event::VerificationStarted {
                entries: report.entries,
                bytes: self.archive.decompressed_size().and_then(|bytes| bytes.try_into().ok()),
            }
            .emit();
        }
        let mut types = FileTypes::new();
        let mut wireless = HashMap::new();
        let mut tickets = Vec::new();
        let mut buffer = vec![0; 2 * 1024 * 1024];
        for index in 0..self.archive.len() {
            crate::progress::check_cancelled()?;
            let mut entry = self.archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            let length = entry.size();
            let source = if entry.compression() == zip::CompressionMethod::Stored {
                ensure!(
                    entry.compressed_size() == length,
                    "stored ZIP entry size mismatch: {name}"
                );
                Some(EntrySource::Stored {
                    archive: &self.source,
                    offset: entry.data_start().context("ZIP entry has no data offset")?,
                    crc: entry.crc32(),
                })
            } else {
                None
            };
            let required = requirements.get(&name);
            let mut verified = required.unwrap_or(&no_digests).verify(
                &mut entry,
                &name,
                length,
                &mut buffer,
                &mut keys,
                source,
            )?;
            if verified.payload_type.is_some() {
                types.insert(name.clone(), verified.payload_type);
            }
            if !verified.ftab.is_empty() {
                wireless.insert(name.clone(), std::mem::take(&mut verified.ftab));
            }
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
        crate::progress::check_cancelled()?;
        report.finish_components();
        for path in tickets {
            crate::progress::check_cancelled()?;
            report
                .im4m_manifests
                .push(self.verify_embedded_manifest(&path, &types, &wireless)?);
        }
        crate::progress::check_cancelled()?;
        Ok(report)
    }
}

type Hashers = HashMap<usize, Box<dyn DynDigest>>;

fn hashers(sizes: impl Iterator<Item = usize>) -> Result<Hashers> {
    let mut hashes = HashMap::new();
    for size in sizes {
        if let Entry::Vacant(slot) = hashes.entry(size) {
            slot.insert(hasher(size).context("unsupported manifest digest size")?);
        }
    }
    Ok(hashes)
}

// All digest algorithms see the same bytes in one pass over each nested payload.
fn check_payloads(
    mut file: impl Read + Seek,
    length: u64,
    pending: &mut HashSet<&[u8]>,
    buffer: &mut [u8],
    name: &str,
    wireless: bool,
) -> Result<FtabDigests> {
    // Centauri tickets identify individual rows, including multiple tags with
    // identical data. Keep those measurements while checking the archive.
    let payloads = firmware::payloads_from(&mut file, length)?;
    let mut hashes = hashers(pending.iter().map(|digest| digest.len()))?;
    let mut ftab = Vec::new();
    for payload in payloads {
        let tag = payload.tag.filter(|_| wireless);
        if pending.is_empty() && tag.is_none() {
            break;
        }
        let range = payload.range;
        file.seek(SeekFrom::Start(range.start))?;
        let mut remaining = range.end - range.start;
        while remaining > 0 {
            let size = remaining.min(buffer.len() as u64) as usize;
            let n = read_chunk(&mut file, &mut buffer[..size])?;
            ensure!(n != 0, "truncated firmware payload in {name}");
            for hash in hashes.values_mut() {
                hash.update(&buffer[..n]);
            }
            remaining -= n as u64;
        }
        for hash in hashes.values_mut() {
            let digest = hash.finalize_reset();
            pending.remove(digest.as_ref());
            if let Some(tag) = tag {
                ftab.push((tag, digest));
            }
        }
    }
    Ok(ftab)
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
    fn verify_aea(
        &self,
        mut measured: ProgressReader<impl Read + Send>,
        name: &str,
        length: u64,
        keys: &mut aea::Keys<'_>,
    ) -> Result<EntryVerification> {
        let mut hashes = hashers(self.components.iter().map(|item| item.expected.len()))?;
        let parallel = !hashes.is_empty() && keys.has_source();
        let measure = |data: &[u8]| {
            for hash in hashes.values_mut() {
                hash.update(data);
            }
            Ok(())
        };
        // Only authenticated plaintext enters the queue. The final digest
        // and coverage still depend on successful verification of every segment.
        let report = if parallel {
            super::stream::prefetch(measure, |blocks| {
                aea::verify_with_keys(&mut measured, length, keys, |data| {
                    Ok(blocks.write_all(data)?)
                })
            })
        } else {
            aea::verify_with_keys(&mut measured, length, keys, measure)
        }
        .with_context(|| format!("checking AEA entry {name}"))?;
        // Missing keys and unsupported profiles still require reading to
        // EOF, so ZIP CRC and length checks cover the entire stored entry.
        measured
            .progress
            .read_chunks(&mut measured.inner, |_| Ok(()))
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
            ftab: Vec::new(),
        })
    }

    fn verify(
        &self,
        reader: &mut (impl Read + Send),
        name: &str,
        length: u64,
        buffer: &mut [u8],
        keys: &mut aea::Keys<'_>,
        source: Option<EntrySource<'_>>,
    ) -> Result<EntryVerification> {
        // A forged ZIP size must not let a decoder fill temporary storage.
        // Read one byte past the declared size to detect overruns and check CRC.
        let mut bounded = reader.take(length.saturating_add(1));
        let reader = &mut bounded;
        let mut progress =
            crate::progress::Progress::new(format!("Verifying {name}"), Some(length), 0);
        let n = read_chunk(reader, buffer).with_context(|| format!("checking ZIP entry {name}"))?;
        if let Some(EntrySource::Boot(component)) = source {
            img4::check_boot_header(&buffer[..n], length, component)?;
        }
        if buffer[..n].starts_with(b"AEA1") {
            ensure!(self.se.len() == 0, "expected SE firmware, found AEA: {name}");
            let inner = buffer[..n].chain(reader);
            return self.verify_aea(ProgressReader { inner, progress }, name, length, keys);
        }
        let resident = n as u64 == length;
        let plist = !self.components.is_empty() && firmware::plist_prefix(&buffer[..n]);
        let bundle = plist
            || !self
                .se
                .verify_prefix(&buffer[..n], length)
                .with_context(|| format!("checking SE firmware {name}"))?;
        ensure!(
            !bundle || length <= firmware::MAX_BUNDLE,
            "firmware payload bundle exceeds memory limit: {name}"
        );
        let mut bundle_bytes = (bundle && !resident).then(Vec::new);
        // Only large non-seekable containers need a temporary copy. Nested
        // indexes may be beyond the first block, even in the final payload.
        enum Container {
            Buffered,
            Stored(super::ImageReader),
            Streaming(std::ops::Range<u64>, Hashers),
            Temporary(std::fs::File),
        }
        let mut container = if !firmware::container_prefix(&buffer[..n]) {
            None
        } else if resident {
            Some(Container::Buffered)
        } else if let Some(EntrySource::Stored { archive, offset, crc }) = source {
            Some(Container::Stored(super::ImageReader::new(archive.open()?, offset, length, crc)?))
        } else if !self.wireless
            && let Some(range) = firmware::single_payload(&buffer[..n], length)
        {
            let hashes = hashers(self.components.iter().map(|item| item.expected.len()))?;
            Some(Container::Streaming(range, hashes))
        } else {
            crate::storage::require(&std::env::temp_dir(), length)?;
            Some(Container::Temporary(tempfile::tempfile()?))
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
        let prefetch = !hashes.is_empty() && length > (2 * buffer.len()) as u64;
        let mut consume = |block: &[u8]| -> Result<()> {
            let n = block.len();
            match &mut container {
                Some(Container::Temporary(file)) => file.write_all(block)?,
                Some(Container::Streaming(range, hashes)) => {
                    let offset =
                        |pos: u64| pos.saturating_sub(progress.completed()).min(n as u64) as usize;
                    let payload = &block[offset(range.start)..offset(range.end)];
                    for hash in hashes.values_mut() {
                        hash.update(payload);
                    }
                }
                _ => {}
            }
            if let Some(bytes) = &mut bundle_bytes {
                ensure!(
                    bytes.len() as u64 + n as u64 <= length,
                    "oversized firmware payload bundle: {name}"
                );
                bytes.extend_from_slice(block);
            }
            for ((_, input), hash) in &mut hashes {
                input.update(hash.as_mut(), block, progress.completed());
            }
            progress.advance(n as u64);
            Ok(())
        };
        consume(&buffer[..n])?;
        if resident {
            // Preserve the first block for the index, including when its
            // size exactly fills the buffer and EOF/CRC is still pending.
            ensure!(
                read_chunk(reader, &mut [0])
                    .with_context(|| format!("checking ZIP entry {name}"))?
                    == 0,
                "oversized ZIP entry {name}"
            );
        } else if prefetch {
            // Overlap decompression and ZIP CRC with the manifest digest.
            read_prefetched(reader, consume)
                .with_context(|| format!("checking ZIP entry {name}"))?;
        } else {
            loop {
                let size = read_chunk(reader, buffer)
                    .with_context(|| format!("checking ZIP entry {name}"))?;
                if size == 0 {
                    break;
                }
                consume(&buffer[..size])?;
            }
        }
        ensure!(progress.completed() == length, "truncated ZIP entry {name}");
        let actual: HashMap<_, _> =
            hashes.into_iter().map(|(key, hash)| (key, hash.finalize())).collect();
        let mut pending = HashSet::new();
        for component in &self.components {
            let expected = &component.expected;
            let matches = DigestInput::file_inputs(payload_type, component.tag)
                .any(|input| actual[&(expected.len(), input)].as_ref() == expected);
            if !matches {
                pending.insert(expected.as_slice());
            }
        }
        if bundle {
            let bytes = bundle_bytes.as_deref().unwrap_or(&buffer[..n]);
            self.se
                .verify(bytes)
                .with_context(|| format!("checking SE firmware {name}"))?;
            if plist {
                for digest in firmware::verify_plist_bundle(bytes)
                    .with_context(|| format!("checking payload bundle {name}"))?
                {
                    pending.remove(digest.as_slice());
                }
            }
        }
        let ftab = match container {
            None => Vec::new(),
            Some(Container::Buffered) => check_payloads(
                Cursor::new(&buffer[..n]),
                length,
                &mut pending,
                &mut [0; 8192],
                name,
                self.wireless,
            )?,
            Some(Container::Stored(file)) => {
                check_payloads(file, length, &mut pending, buffer, name, self.wireless)?
            }
            Some(Container::Streaming(_, hashes)) => {
                for hash in hashes.into_values() {
                    pending.remove(hash.finalize().as_ref());
                }
                Vec::new()
            }
            Some(Container::Temporary(file)) => {
                check_payloads(file, length, &mut pending, buffer, name, self.wireless)?
            }
        };
        if !pending.is_empty() {
            if let Some(EntrySource::Boot(component)) = source {
                anyhow::bail!("component {component} digest mismatch: digest verification failed");
            }
            anyhow::bail!("manifest digest mismatch: {name}: digest verification failed");
        }
        progress.finish();
        Ok(EntryVerification {
            payload_type,
            ftab,
            digests: self.components.len() + self.se.len(),
            aea: None,
        })
    }
}

/// The bytes checked are the bytes written. Only publish a temporary image
/// or send FileDataDone after the complete entry and its digests pass.
pub(super) fn verify_image<'a>(
    reader: impl Read + Send,
    output: Option<&mut (dyn Write + Send)>,
    path: &str,
    length: u64,
    component: &str,
    identities: impl IntoIterator<Item = &'a super::Identity>,
    options: &aea::Options,
) -> Result<FileVerification> {
    struct CopyImage<'a, R> {
        reader: R,
        output: Option<&'a mut (dyn Write + Send)>,
        remaining: u64,
    }

    impl<R: Read> Read for CopyImage<'_, R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some(output) = &mut self.output else {
                return self.reader.read(buffer);
            };
            // Fill one read-ahead block before handing it to the writer. A
            // DEFLATE decoder can otherwise produce thousands of tiny writes.
            let size = buffer.len().min(STREAM_CHUNK);
            let n = read_chunk(&mut self.reader, &mut buffer[..size])?;
            // The verifier deliberately probes one byte past EOF.
            self.remaining = self
                .remaining
                .checked_sub(n as u64)
                .ok_or_else(|| std::io::Error::other("oversized ZIP entry"))?;
            output.write_all(&buffer[..n])?;
            Ok(n)
        }
    }

    let mut requirements = EntryDigests::default();
    for id in identities {
        let entry = wire::get(&id.value, &["Manifest", component])?;
        requirements.se.include(component, entry)?;
        if let Some(expected) = component_digest(entry)? {
            requirements.components.insert(ComponentDigest {
                tag: id.entry_type(component, entry)?,
                expected: expected.to_vec(),
            });
        }
    }
    let verified = requirements.verify(
        &mut CopyImage { reader, output, remaining: length },
        path,
        length,
        &mut vec![0; length.clamp(1, 1024 * 1024) as usize],
        &mut options.keys(),
        None,
    )?;
    if let Some(report) = &verified.aea
        && let Some(reason) = &report.skipped_reason
    {
        let scope = if report.integrity_verified {
            "AEA integrity checked"
        } else {
            "ZIP CRC only"
        };
        crate::log!(Warning, "ipsw:coverage", "{path}: {scope}; {reason}");
    }
    Ok(verified.into_file(path.into(), length, Some(&requirements)))
}

#[cfg(test)]
#[path = "../../tests/unit/ipsw/verify.rs"]
mod tests;
