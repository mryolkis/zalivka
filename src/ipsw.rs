mod digest;
mod identity;
mod stream;
mod verify;
use crate::{aea, img4, wire};
use anyhow::{Context, Result, ensure};
pub use digest::verify_digest;
pub use identity::{Behavior, Identity, IdentitySummary};
use plist::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, Weak},
};
pub use stream::ImageReader;
use stream::{STREAM_CHUNK, copy_prefetched};
pub use verify::{FileVerification, Verification};
use zip::{ZipArchive, read::ZipFile};

const MAX_IM4M: u64 = 16 * 1024 * 1024;
pub const MAX_COMPONENT: u64 = 1024 * 1024 * 1024;

// Universal macOS manifests can exceed 32 MiB. Keep decompressed metadata bounded.
const MAX_BUILD_MANIFEST: u64 = 256 * 1024 * 1024;

/// A stage-one component may omit IsLoadedByiBoot. A loaded component must
/// declare its stage explicitly so missing metadata cannot send it to stage two.
pub(crate) fn iboot_stage(
    name: &str,
    entry: &Value,
    tag: Option<[u8; 4]>,
) -> Result<Option<usize>> {
    let loaded = wire::flag(entry, &["Info", "IsLoadedByiBoot"])?;
    let first = wire::optional_boolean(entry, &["Info", "IsLoadedByiBootStage1"])?;
    let stage = match (loaded, first) {
        (_, Some(true)) => 0,
        (true, Some(false)) => 1,
        (true, None) => anyhow::bail!("strict restore requires {name} Info.IsLoadedByiBootStage1"),
        _ => return Ok(None),
    };
    ensure!(
        tag.is_some(),
        "cannot resolve iBoot firmware payload type for {name}: no manifest override or valid IM4P header"
    );
    Ok(Some(stage))
}

/// Signing-only entries may omit a path; present metadata must still be valid.
pub(crate) fn component_path(entry: &Value) -> Result<Option<&str>> {
    let Some(path) = wire::optional(entry, &["Info", "Path"])? else {
        return Ok(None);
    };
    let path = path.as_string().context("invalid component path")?;
    validate_path(path)?;
    ensure!(!path.ends_with('/'), "component path names a directory");
    Ok(Some(path))
}

/// File digests are required for trusted payloads; fileless signing entries
/// may request an empty server-generated measurement. Check both consistently.
pub(crate) fn component_digest(entry: &Value) -> Result<Option<&[u8]>> {
    let trusted = wire::flag(entry, &["Trusted"])?;
    let digest = wire::optional(entry, &["Digest"])?
        .map(|value| value.as_data().context("invalid component Digest"))
        .transpose()?
        .filter(|digest| !digest.is_empty());
    ensure!(
        !trusted || component_path(entry)?.is_none() || digest.is_some(),
        "strict restore requires nonempty component Digest for a trusted file"
    );
    if let Some(digest) = digest {
        ensure!(
            [20, 32, 48].contains(&digest.len()),
            "unsupported component Digest size {}",
            digest.len()
        );
    }
    Ok(digest)
}

/// All independent cursors must refer to the originally opened archive.
struct ArchiveSource {
    path: PathBuf,
    file: same_file::Handle,
    original_manifest: Weak<Value>,
    manifest_sha256: [u8; 32],
}

impl ArchiveSource {
    fn open(&self) -> Result<File> {
        let file = File::open(&self.path).context("opening IPSW")?;
        // Check the opened handle itself, not the path before or after open.
        ensure!(
            same_file::Handle::from_file(file.try_clone()?)? == self.file,
            "IPSW file was replaced while restoring"
        );
        Ok(file)
    }
}

pub struct Ipsw {
    source: Arc<ArchiveSource>,
    archive: ZipArchive<BufReader<File>>,
    pub manifest: Arc<Value>,
    prepared_images: HashMap<String, Arc<tempfile::NamedTempFile>>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct FirmwareInfo {
    pub version: Option<String>,
    pub build: Option<String>,
    pub products: Vec<String>,
    pub build_manifest_sha256: String,
}

impl Ipsw {
    /// Independent file cursor and ZIP reader for a concurrent restore request.
    /// File::try_clone shares the seek position and cannot be used here.
    pub fn reopen(&self) -> Result<Self> {
        let open = self.worker_reader();
        open()
    }

    /// Capture the immutable inputs now, leaving disk I/O to the request thread.
    pub(crate) fn worker_reader(&self) -> impl FnOnce() -> Result<Self> + use<> {
        let source = self.source.clone();
        let prepared_images = self.prepared_images.clone();
        let manifest = self.manifest.clone();
        move || {
            // The public Arc can be replaced or edited with Arc::make_mut.
            ensure!(
                source.original_manifest.ptr_eq(&Arc::downgrade(&manifest)),
                "IPSW BuildManifest changed while restoring"
            );
            let mut archive = Self::open_archive(&source.path, source.open()?)?;
            // Recheck the ZIP stream and exact manifest bytes without building
            // another multi-megabyte plist tree for every concurrent request.
            let entry = Self::manifest_entry(&mut archive)?;
            let length = entry.size();
            let mut entry = entry.take(length + 1);
            let mut hash = Sha256::new();
            let mut buffer = vec![0; STREAM_CHUNK];
            loop {
                let n = stream::read_chunk(&mut entry, &mut buffer)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
            }
            ensure!(
                entry.limit() == 1 && hash.finalize().as_slice() == source.manifest_sha256,
                "IPSW BuildManifest changed while restoring"
            );
            drop(entry);
            Ok(Self {
                source,
                archive,
                manifest,
                prepared_images,
            })
        }
    }

    fn open_archive(path: &Path, file: File) -> Result<ZipArchive<BufReader<File>>> {
        crate::log!(Trace, "ipsw:zip", "Opening {}", path.display());
        // IPSWs are ordinary ZIPs at offset zero. Offset autodetection scans
        // large ZIP64 images for self-extracting prefixes, which is very slow
        // over Windows filesystem bridges.
        let archive = ZipArchive::with_config(
            zip::read::Config {
                archive_offset: zip::read::ArchiveOffset::Known(0),
            },
            BufReader::with_capacity(128 * 1024, file),
        )
        .context("reading IPSW ZIP directory")?;
        let mut names = HashSet::with_capacity(archive.len());
        for name in archive.file_names() {
            let name = name?;
            validate_path(&name)?;
            ensure!(names.insert(name.clone()), "duplicate IPSW entry {name}");
        }
        crate::log!(Trace, "ipsw:zip", "Files={}", archive.len());
        Ok(archive)
    }

    fn manifest_entry(
        archive: &mut ZipArchive<BufReader<File>>,
    ) -> Result<ZipFile<'_, BufReader<File>>> {
        let entry = archive
            .by_name("BuildManifest.plist")
            .context("IPSW has no BuildManifest.plist")?;
        ensure!(entry.size() <= MAX_BUILD_MANIFEST, "BuildManifest too large");
        Ok(entry)
    }

    /// XML can be decoded as it is inflated. Binary plists and legacy ASCII
    /// detection require a seekable input. Both paths hash the original bytes.
    fn read_manifest<T>(
        archive: &mut ZipArchive<BufReader<File>>,
        parse: impl FnOnce(&mut dyn Iterator<Item = wire::PlistEventResult>) -> Result<T>,
    ) -> Result<(T, [u8; 32])> {
        struct Hashed<R> {
            entry: io::Take<R>,
            hash: Sha256,
        }

        impl<R: Read> Read for Hashed<R> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                crate::progress::check_cancelled()?;
                let n = self.entry.read(out)?;
                self.hash.update(&out[..n]);
                Ok(n)
            }
        }

        let entry = Self::manifest_entry(archive)?;
        let length = entry.size();
        let mut input = Hashed {
            entry: entry.take(length + 1),
            hash: Sha256::new(),
        };
        let mut reader =
            BufReader::with_capacity(STREAM_CHUNK.min(length as usize + 1), &mut input);
        let start = reader.fill_buf()?;
        let start = start.strip_prefix(b"\xef\xbb\xbf").unwrap_or(start).trim_ascii_start();
        let decode = |events: &mut dyn Iterator<Item = wire::PlistEventResult>| -> Result<T> {
            let mut checked = wire::checked_plist_events(events);
            let value = parse(&mut checked)?;
            ensure!(checked.next().transpose()?.is_none(), "multiple BuildManifest values");
            Ok(value)
        };
        let value = if start.starts_with(b"<") {
            decode(&mut plist::stream::XmlReader::new(&mut reader))?
        } else {
            let mut data = Vec::new();
            data.try_reserve_exact(length as usize + 1)?;
            reader.read_to_end(&mut data)?;
            decode(&mut plist::stream::Reader::new(io::Cursor::new(data)))?
        };
        // Check the CRC even if the decoder has already found the closing tag.
        io::copy(&mut reader, &mut io::sink())?;
        ensure!(input.entry.limit() == 1, "incorrect BuildManifest size");
        crate::progress::check_cancelled()?;
        Ok((value, input.hash.finalize().into()))
    }

    // Both the metadata limit and the ZIP's own uncompressed size are binding.
    fn read_entry(mut entry: ZipFile<'_, BufReader<File>>, extra: usize) -> Result<Vec<u8>> {
        let size = usize::try_from(entry.size())?;
        // Callers bound the size before allocation. Reserve the EOF probe too,
        // so an exact power of two does not double a large component's buffer.
        let limit = size.checked_add(1).context("ZIP entry size overflow")?;
        crate::progress::check_cancelled()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(limit.checked_add(extra).context("ZIP buffer size overflow")?)?;
        // Even a single compressed BuildManifest can take seconds to read.
        // Stop between blocks without allocating a separate staging buffer.
        while bytes.len() < limit {
            let block = (limit - bytes.len()).min(1024 * 1024);
            let read = entry.by_ref().take(block as u64).read_to_end(&mut bytes)?;
            crate::progress::check_cancelled()?;
            if read < block {
                break;
            }
        }
        ensure!(bytes.len() <= size, "ZIP entry exceeds declared size");
        ensure!(bytes.len() == size, "truncated ZIP entry");
        Ok(bytes)
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::from_file(path, File::open(path).context("opening IPSW")?)
    }

    pub(crate) fn from_file(path: &Path, file: File) -> Result<Self> {
        let handle = same_file::Handle::from_file(file.try_clone()?)?;
        let mut archive = Self::open_archive(path, file)?;
        let (manifest, manifest_sha256) =
            Self::read_manifest(&mut archive, |events| Ok(Arc::new(Value::from_events(events)?)))?;
        ensure!(
            wire::get(&manifest, &["BuildIdentities"])?
                .as_array()
                .is_some_and(|identities| !identities.is_empty()),
            "BuildIdentities must be a nonempty array"
        );
        let products = wire::get(&manifest, &["SupportedProductTypes"])?
            .as_array()
            .context("invalid product types")?;
        ensure!(
            !products.is_empty()
                && products
                    .iter()
                    .all(|value| value.as_string().is_some_and(|value| !value.is_empty())),
            "IPSW must declare nonempty SupportedProductTypes"
        );
        Ok(Self {
            source: Arc::new(ArchiveSource {
                path: path.into(),
                file: handle,
                original_manifest: Arc::downgrade(&manifest),
                manifest_sha256,
            }),
            archive,
            manifest,
            prepared_images: HashMap::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.source.path
    }

    pub fn firmware_info(&self) -> Result<FirmwareInfo> {
        let field = |key| wire::string(&self.manifest, &[key]).ok().map(str::to_owned);
        let products = wire::get(&self.manifest, &["SupportedProductTypes"])?
            .as_array()
            .context("invalid product types")?
            .iter()
            .filter_map(|value| value.as_string().map(str::to_owned))
            .collect();
        Ok(FirmwareInfo {
            version: field("ProductVersion"),
            build: field("ProductBuildVersion"),
            products,
            build_manifest_sha256: base16ct::lower::encode_string(&self.source.manifest_sha256),
        })
    }

    pub fn contains(&self, path: &str) -> bool {
        self.archive.index_for_name(path).is_some()
    }

    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        self.read_limited(path, MAX_COMPONENT, 0)
    }

    pub(crate) fn read_limited(&mut self, path: &str, limit: u64, extra: usize) -> Result<Vec<u8>> {
        validate_path(path)?;
        let entry = self
            .archive
            .by_name(path)
            .with_context(|| format!("missing IPSW component {path}"))?;
        ensure!(entry.size() <= limit, "IPSW entry exceeds memory limit {limit}");
        crate::log!(Trace, "ipsw:read", "{path}: {} B; limit={limit}", entry.size());
        Self::read_entry(entry, extra).with_context(|| format!("reading IPSW entry {path}"))
    }

    /// Read and verify a namespace bundle once, with its limit checked before allocation.
    pub(crate) fn plist_component(&mut self, id: &Identity, name: &str) -> Result<Vec<u8>> {
        let entry = wire::get(&id.value, &["Manifest", name])?;
        id.entry_type(name, entry)?;
        let expected = component_digest(entry)?
            .context("namespace updater requires a nonempty supported manifest Digest")?;
        let data = self.read_limited(id.path(name)?, crate::firmware::MAX_BUNDLE, 0)?;
        let digests = crate::firmware::verify_plist_bundle(&data)
            .with_context(|| format!("checking component {name} payload bundle"))?;
        ensure!(
            !digests.is_empty(),
            "namespace updater requires a verified plist payload bundle; payload layout is not described"
        );
        ensure!(
            digests.contains(expected) || verify_digest(&data, expected).is_ok(),
            "component {name} digest mismatch"
        );
        Ok(data)
    }

    pub fn component(&mut self, id: &Identity, name: &str) -> Result<Vec<u8>> {
        self.read_component(id, name, 0)
    }

    fn read_component(&mut self, id: &Identity, name: &str, extra: usize) -> Result<Vec<u8>> {
        let entry = wire::get(&id.value, &["Manifest", name])?;
        let tag = id.entry_type(name, entry)?;
        let digest = component_digest(entry).with_context(|| format!("checking {name} Digest"))?;
        let mut se = digest::SeHashes::default();
        se.include(name, entry)?;
        let limit = if se.len() == 0 {
            MAX_COMPONENT
        } else {
            crate::firmware::MAX_BUNDLE
        };
        let data = self.read_limited(id.path(name)?, limit, extra)?;
        se.verify(&data)?;
        if let Some(expected) = digest {
            let matches = digest::matches_component(&data, tag, expected)?;
            let digests = crate::firmware::verify_plist_bundle(&data)
                .with_context(|| format!("checking component {name} payload bundle"))?;
            ensure!(
                matches || digests.contains(expected),
                "component {name} digest mismatch: digest verification failed"
            );
        }
        Ok(data)
    }

    pub fn personalized(&mut self, id: &Identity, name: &str, ticket: &Value) -> Result<Vec<u8>> {
        crate::log!(Trace, "ipsw:sign", "{name}; identity={}", id.index);
        if name == "Ap,LocalPolicy" {
            return img4::personalize(&img4::empty_local_policy(), crate::tss::ticket(ticket)?);
        }
        // Leave room for the ticket, DER headers and a nonce slot. Growing a
        // large allocation even by a few bytes can copy the entire component.
        // Unwrapped, untrusted files need no ticket. Larger TBM data can grow
        // the buffer when its actual encoded size is known.
        let extra = crate::tss::ticket(ticket).map_or(0, |data| data.len() + 128);
        let bytes = self.read_component(id, name, extra)?;
        // Trusted is a signing attribute, not the IMG4 transport container.
        // InputDevice is an untrusted IM4P but still needs the IMG4 wrapper.
        if !wire::flag(&id.value, &["Manifest", name, "Trusted"])?
            && img4::type_offset(&bytes).is_none()
        {
            return Ok(bytes);
        }
        img4::personalize_component(name, bytes.into(), ticket, &id.value)
    }

    /// Stream even multi-gigabyte images without keeping them in memory.
    pub fn stream(&mut self, path: &str, out: &mut impl Write) -> Result<u64> {
        validate_path(path)?;
        if self.prepared_images.contains_key(path) {
            return self.image(path)?.copy_to(out);
        }
        let mut entry = self.archive.by_name(path)?;
        crate::log!(
            Trace,
            "ipsw:stream",
            "{path}: {} B; compression={:?}",
            entry.size(),
            entry.compression()
        );
        let expected = entry.size();
        if entry.compression() == zip::CompressionMethod::Stored {
            // Stored and prepared images share the same independent bounded
            // reader, CRC validation and truncation checks used by ASR.
            drop(entry);
            return self.image(path)?.copy_to(out);
        }
        let mut bounded = (&mut entry).take(expected);
        let written = if expected <= STREAM_CHUNK as u64 {
            std::io::copy(&mut bounded, out)?
        } else {
            copy_prefetched(bounded, out)?
        };
        ensure!(written == expected, "truncated ZIP entry {path}");
        // Trigger the final CRC check without forwarding undeclared bytes.
        ensure!(stream::read_chunk(&mut entry, &mut [0])? == 0, "oversized ZIP entry {path}");
        Ok(written)
    }

    pub fn size(&mut self, path: &str) -> Result<u64> {
        Ok(self.archive.by_name(path)?.size())
    }

    /// Source objects retain their original bytes, including any IM4P tag.
    /// Check the manifest's accepted digest inputs during the same ZIP pass.
    pub(crate) fn stream_component(
        &mut self,
        id: &Identity,
        name: &str,
        output: &mut (impl Write + Send),
    ) -> Result<()> {
        let path = id.path(name)?;
        let mut image;
        let mut entry;
        let (reader, length): (&mut (dyn Read + Send), _) =
            if self.prepared_images.contains_key(path) {
                image = self.image(path)?;
                let size = image.size();
                (&mut image, size)
            } else {
                entry = self.archive.by_name(path)?;
                let size = entry.size();
                (&mut entry, size)
            };
        let copy = move |out: &mut (dyn Write + Send)| {
            verify::verify_image(
                reader,
                Some(out),
                path,
                length,
                name,
                [id],
                &aea::Options::default(),
            )
            .map(drop)
        };
        if length > STREAM_CHUNK as u64 {
            stream::prefetch(|bytes| Ok(output.write_all(bytes)?), |blocks| copy(blocks))
        } else {
            copy(output)
        }
    }

    pub fn unix_mode(&mut self, path: &str) -> Result<u32> {
        let e = self.archive.by_name(path)?;
        Ok(e.unix_mode().unwrap_or(if e.is_dir() { 0o040755 } else { 0o100644 }))
    }

    /// Validate the filesystem and prepare a seekable copy when compressed.
    pub fn prepare_filesystem(&mut self, id: &Identity) -> Result<()> {
        self.prepare_filesystems(id, None)
    }

    pub(crate) fn prepare_filesystems(
        &mut self,
        id: &Identity,
        recovery: Option<&Identity>,
    ) -> Result<()> {
        self.process_filesystems(
            id,
            recovery,
            Some(&std::env::temp_dir()),
            &aea::Options::default(),
        )
        .map(drop)
    }

    /// Offline plan: check the same OS entries without materializing images for ASR.
    pub fn check_filesystems(&mut self, id: &Identity) -> Result<Vec<FileVerification>> {
        self.check_filesystems_with_options(id, &aea::Options::default())
    }

    /// Planning uses only local AEA keys, even when a caller also uses online verification.
    pub fn check_filesystems_with_options(
        &mut self,
        id: &Identity,
        options: &aea::Options,
    ) -> Result<Vec<FileVerification>> {
        ensure!(!options.online, "filesystem planning requires offline AEA options");
        let recovery = self.validated_recovery(id)?;
        self.process_filesystems(id, recovery.as_ref(), None, options)
    }

    pub(crate) fn validated_recovery(&mut self, id: &Identity) -> Result<Option<Identity>> {
        let summary = id.summary()?;
        let hardware = (summary.chip_id.try_into()?, summary.board_id.try_into()?);
        let mut recovery = self.recovery_for(hardware, id)?;
        if let Some(recovery) = &mut recovery {
            // Both signing requests target the same SoC, including when a
            // Port DFU controller still has to hand off to ROM DFU.
            ensure!(
                wire::number_at(&id.value, &["ApSecurityDomain"])?
                    == wire::number_at(&recovery.value, &["ApSecurityDomain"])?,
                "recoveryOS ApSecurityDomain disagrees with restore identity"
            );
            self.validate_identity(recovery)?;
        }
        Ok(recovery)
    }

    /// A shared restore / recoveryOS image must satisfy both identities in one pass.
    fn process_filesystems(
        &mut self,
        id: &Identity,
        recovery: Option<&Identity>,
        directory: Option<&Path>,
        options: &aea::Options,
    ) -> Result<Vec<FileVerification>> {
        let mut files = Vec::with_capacity(2);
        if let Some(recovery) = recovery {
            if recovery.path("OS")? == id.path("OS")? {
                files.push(self.process_filesystem(id, Some(recovery), directory, options)?);
                return Ok(files);
            }
            files.push(self.process_filesystem(recovery, None, directory, options)?);
        }
        files.push(self.process_filesystem(id, None, directory, options)?);
        Ok(files)
    }

    fn process_filesystem(
        &mut self,
        id: &Identity,
        shared: Option<&Identity>,
        directory: Option<&Path>,
        options: &aea::Options,
    ) -> Result<FileVerification> {
        let path = id.path("OS")?;
        let identities = std::iter::once(id).chain(shared);
        if self.prepared_images.contains_key(path) {
            let image = self.image(path)?;
            let size = image.size();
            return verify::verify_image(image, None, path, size, "OS", identities, options);
        }
        let entry = self.archive.by_name(path)?;
        let size = entry.size();
        ensure!(size > 0, "IPSW filesystem image is empty: {path}");
        // Stored entries are already seekable. Only compressed images need a copy.
        let mut image = if let Some(directory) = directory
            && entry.compression() != zip::CompressionMethod::Stored
        {
            crate::storage::require(directory, size)?;
            Some(
                tempfile::NamedTempFile::new_in(directory)
                    .context("preparing filesystem temporary storage before restore")?,
            )
        } else {
            None
        };
        let report = verify::verify_image(
            entry,
            image.as_mut().map(|file| file.as_file_mut() as &mut (dyn Write + Send)),
            path,
            size,
            "OS",
            identities,
            options,
        )
        .with_context(|| format!("checking filesystem {path}"))?;
        if let Some(mut image) = image {
            image.flush()?;
            self.prepared_images.insert(path.into(), Arc::new(image));
        }
        Ok(report)
    }

    pub fn files(&self) -> Result<Vec<String>> {
        self.archive.file_names().map(|n| Ok(n?.into_owned())).collect()
    }

    /// An independent, bounded cursor over a stored entry or a prepared image.
    /// Compressed filesystems must be prepared before booting the device.
    pub fn image(&mut self, path: &str) -> Result<ImageReader> {
        validate_path(path)?;
        let entry = self.archive.by_name(path)?;
        let size = entry.size();
        let expected_crc = entry.crc32();
        let (file, start) = if let Some(prepared) = self.prepared_images.get(path) {
            (prepared.reopen().context("opening prepared filesystem")?, 0)
        } else {
            ensure!(
                entry.compression() == zip::CompressionMethod::Stored,
                "compressed filesystem was not prepared before starting restore"
            );
            ensure!(entry.compressed_size() == size, "stored ZIP entry size mismatch: {path}");
            (self.source.open()?, entry.data_start().context("ZIP entry has no data offset")?)
        };
        ImageReader::new(file, start, size, expected_crc)
            .with_context(|| format!("opening filesystem image {path}"))
    }

    pub(crate) fn verify_boot_component(&mut self, id: &Identity, name: &str) -> Result<Vec<u8>> {
        ensure!(
            wire::get(&id.value, &["Manifest", name, "Digest"])?
                .as_data()
                .is_some_and(|digest| !digest.is_empty()),
            "strict restore requires a nonempty boot component Digest for {name}"
        );
        let bytes = self.component(id, name)?;
        img4::check_boot_header(&bytes, bytes.len() as u64, name)?;
        Ok(bytes)
    }

    /// Check shared restore/RecoveryOS metadata without selecting boot stages.
    pub fn validate_identity(&mut self, id: &mut Identity) -> Result<()> {
        self.resolve_types(id)?;
        wire::optional_boolean(&id.value, &["Info", "RequiresUIDMode"])?;
        wire::optional_boolean(&id.value, &["Info", "RequiresNonceSlot"])?;
        for (name, entry) in id.manifest()? {
            component_digest(entry).with_context(|| format!("checking {name} Digest"))?;
            digest::SeHashes::default().include(name, entry)?;
            let tag = id.entry_type(name, entry)?;
            img4::nonce_slot(&id.value, tag)?;
            iboot_stage(name, entry, tag)?;
            if let Some(info) = wire::dictionary(entry)?.get("Info") {
                for key in [
                    "Personalize",
                    "IsFirmwarePayload",
                    "IsSecondaryFirmwarePayload",
                    "IsFUDFirmware",
                    "IsEarlyAccessFirmware",
                    "IsiBootEANFirmware",
                    "IsiBootNonEssentialFirmware",
                ] {
                    wire::optional_boolean(info, &[key])
                        .with_context(|| format!("invalid {name} Info.{key}: expected boolean"))?;
                }
            }
            if let Some(path) = component_path(entry)
                .with_context(|| format!("invalid manifest component {name}"))?
            {
                let file = self
                    .archive
                    .by_name(path)
                    .with_context(|| format!("IPSW is missing {name}: {path}"))?;
                ensure!(!file.is_dir(), "IPSW component {name} is a directory: {path}");
                ensure!(name != "OS" || file.size() != 0, "IPSW filesystem image is empty: {path}");
            }
        }
        id.path("OS")?;
        Ok(())
    }

    /// Read only IM4P headers, retaining the original manifest for TSS and restored.
    pub(crate) fn resolve_types(&mut self, id: &mut Identity) -> Result<()> {
        let mut types = std::collections::HashMap::new();
        for (name, entry) in id.manifest()? {
            if img4::component_tag(name, Some(entry))?.is_some() {
                continue;
            }
            let Some(path) = component_path(entry)? else {
                continue;
            };
            if types.contains_key(path) {
                continue;
            }
            let entry = self
                .archive
                .by_name(path)
                .with_context(|| format!("missing IPSW component {name}: {path}"))?;
            // A canonical DER sequence header plus the IM4P magic and four-byte
            // type fit in 32 bytes, independently of the image body length.
            let mut prefix = Vec::new();
            entry.take(32).read_to_end(&mut prefix)?;
            types.insert(path.to_owned(), img4::payload_type(&prefix));
        }
        id.file_types = types;
        self.resolve_measurement_types(id)?;
        Ok(())
    }

    /// Use the IPSW's global AP manifest to name measurements of raw images.
    /// Never infer a type from the personalized ticket we are about to validate.
    fn resolve_measurement_types(&mut self, id: &mut Identity) -> Result<()> {
        id.measurement_types.clear();
        let mut unresolved = Vec::new();
        for (name, entry) in id.manifest()? {
            if id.entry_type(name, entry)?.is_none()
                && let Some(digest) = component_digest(entry)?
            {
                unresolved.push((name.clone(), digest.to_vec()));
            }
        }
        if unresolved.is_empty() {
            return Ok(());
        }
        let (variant, class) = identity::manifest_location(&id.value)?;
        let path = format!("Firmware/Manifests/restore/{variant}/apticket.{class}.im4m");
        validate_path(&path)?;
        if !self.contains(&path) {
            return Ok(());
        }
        let bytes = self.read_limited(&path, MAX_IM4M, 0)?;
        let manifest = img4::Manifest::parse(&bytes)
            .with_context(|| format!("parsing global AP manifest {path}"))?;
        manifest
            .check_hardware(&id.value)
            .with_context(|| format!("checking global AP manifest {path}"))?;
        let digests = manifest.digests()?;
        for (name, expected) in unresolved {
            let mut matching = digests.iter().filter(|(_, actual)| **actual == expected);
            if let Some((&tag, _)) = matching.next() {
                ensure!(
                    matching.next().is_none(),
                    "ambiguous global IM4M measurement type for {name}"
                );
                id.measurement_types.insert(name, tag);
            }
        }
        Ok(())
    }
}

pub fn validate_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && !path.contains(['\\', ':', '\0'])
            && !path.starts_with('/')
            && !path.contains("//"),
        "unsafe archive path {path:?}"
    );
    ensure!(
        Path::new(path).components().all(|c| matches!(c, Component::Normal(_))),
        "unsafe archive path {path:?}"
    );
    ensure!(!path.split('/').any(|p| p == "." || p == ".."), "unsafe archive path {path:?}");
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/ipsw.rs"]
mod tests;
