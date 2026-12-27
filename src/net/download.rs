use super::{agent_with_body_timeout, fetch, validate_apple_url};
use anyhow::{Context, Result, ensure};
use sha2::digest::DynDigest;
use std::{
    fs::File,
    io::{self, ErrorKind, Read, Seek, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use ureq::http::{Request, Response, StatusCode};

pub fn download(url: &str, destination: &Path, expected_sha256: &str) -> Result<()> {
    let expected = crate::device::decode_hex(expected_sha256)?;
    ensure!(expected.len() == 32, "SHA-256 must contain 64 hexadecimal digits");
    download_verified(url, destination, &expected)
}

fn download_hasher(expected: &[u8]) -> Result<Box<dyn DynDigest>> {
    ensure!([20, 32].contains(&expected.len()), "unsupported firmware checksum length");
    crate::checksum::hasher(expected.len()).context("unsupported firmware checksum length")
}

pub fn verify_file(path: &Path, expected: &[u8]) -> Result<()> {
    verified_file(path, expected).map(drop)
}

/// Keep the checked file open so a subsequent ZIP scan uses this exact file.
pub(crate) fn verified_file(path: &Path, expected: &[u8]) -> Result<File> {
    let mut hash = download_hasher(expected)?;
    let mut file = File::open(path)?;
    hash_file(&mut file, hash.as_mut())?;
    ensure!(hash.finalize().as_ref() == expected, "firmware checksum mismatch: {}", path.display());
    file.rewind()?;
    Ok(file)
}

fn hash_file(file: &mut File, hash: &mut dyn DynDigest) -> Result<u64> {
    let mut progress =
        crate::progress::Progress::new("IPSW verification", Some(file.metadata()?.len()), 0);
    progress.read_chunks(file, |chunk| {
        hash.update(chunk);
        Ok(())
    })?;
    progress.finish();
    Ok(progress.completed())
}

/// Apple publishes SHA-1 for catalog IPSWs; explicit downloads use SHA-256.
pub fn download_verified(url: &str, destination: &Path, expected: &[u8]) -> Result<()> {
    downloaded_file(url, destination, expected).map(drop)
}

/// Keep the verified file open for the ZIP reader, including on resume.
pub(crate) fn downloaded_file(url: &str, destination: &Path, expected: &[u8]) -> Result<File> {
    validate_apple_url(url)?;
    // RecvBody is a total body deadline, not an inactivity timer. A full IPSW
    // can take hours; retain connect/header deadlines without a body limit.
    let agent = agent_with_body_timeout(None);
    download_from(destination, expected, 5, |offset| fetch(firmware_request(url, offset)?, &agent))
}

pub(super) fn retryable_download(error: &anyhow::Error) -> bool {
    use ureq::Error as HttpError;
    error.chain().any(|cause| {
        let io = cause.downcast_ref::<io::Error>();
        let http = cause
            .downcast_ref::<HttpError>()
            .or_else(|| io?.get_ref()?.downcast_ref::<HttpError>());
        matches!(
            http,
            Some(
                HttpError::Io(_)
                    | HttpError::Timeout(_)
                    | HttpError::ConnectionFailed
                    | HttpError::HostNotFound
                    | HttpError::Protocol(_)
                    | HttpError::StatusCode(408 | 429 | 500 | 502 | 503 | 504)
            )
        ) || matches!(
            io.map(io::Error::kind),
            Some(
                ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::TimedOut
            )
        )
    })
}

pub(super) fn firmware_request(url: &str, offset: u64) -> Result<Request<Vec<u8>>> {
    let mut request = Request::get(url).header("Accept-Encoding", "identity");
    if offset > 0 {
        request = request.header("Range", format!("bytes={offset}-"));
    }
    Ok(request.body(Vec::new())?)
}

pub(super) fn download_from(
    destination: &Path,
    expected: &[u8],
    maximum_retries: u8,
    request: impl FnMut(u64) -> Result<Response<ureq::Body>>,
) -> Result<File> {
    ensure!(!destination.exists(), "destination already exists");
    let mut part_name = destination.as_os_str().to_owned();
    part_name.push(".part");
    let part = PathBuf::from(part_name);
    let mut download = PartialDownload::open(&part, expected)?;
    // A crash can leave the whole verified file under its temporary name.
    if !download.verified() {
        download.transfer(
            crate::storage::parent_directory(destination),
            maximum_retries,
            request,
        )?;
    }
    download.file.sync_all()?;
    download.file.rewind()?;
    let file = download.file.try_clone()?;
    crate::progress::check_cancelled()?;
    // The lock protects the open file. A renamed or replaced .part path
    // must not publish unrelated bytes under the verified filename.
    let verified = same_file::Handle::from_file(download.file.try_clone()?)?;
    ensure!(
        std::fs::symlink_metadata(&part)?.file_type().is_file()
            && verified == same_file::Handle::from_path(&part)?,
        "partial download was replaced before publication"
    );
    // Use a no-replace rename where supported (including Windows exFAT).
    // Keep the partial available for retry if publication fails.
    let mut partial = tempfile::TempPath::try_from_path(part)?;
    partial.disable_cleanup(true);
    partial
        .persist_noclobber(destination)
        .map_err(|error| error.error)
        .context("publishing verified download")?;
    ensure!(
        verified == same_file::Handle::from_path(destination)?,
        "verified download was replaced during publication"
    );
    Ok(file)
}

enum DownloadStep {
    More,
    Restart,
    Complete,
    Interrupted(anyhow::Error),
}

/// The locked partial, byte offset and rolling checksum advance together.
struct PartialDownload<'a> {
    file: File,
    hash: Box<dyn DynDigest>,
    total: u64,
    expected: &'a [u8],
    length: Option<u64>,
    progress: Option<crate::progress::Progress>,
}

impl Drop for PartialDownload<'_> {
    fn drop(&mut self) {
        // A subprocess can inherit the descriptor until exec. Closing our
        // handle alone would leave the lock held by that inherited copy.
        let _ = self.file.unlock();
    }
}

impl<'a> PartialDownload<'a> {
    fn open(path: &Path, expected: &'a [u8]) -> Result<Self> {
        let hash = download_hasher(expected)?;
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                ensure!(metadata.file_type().is_file(), "partial download is not a regular file")
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("checking .part file"),
        }
        let file = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .context("opening .part file")?;
        file.try_lock()
            .map_err(|error| anyhow::anyhow!("firmware download is locked: {error}"))?;
        let mut download = Self {
            file,
            hash,
            total: 0,
            expected,
            length: None,
            progress: None,
        };
        let metadata = download.file.metadata()?;
        ensure!(metadata.is_file(), "partial download is not a regular file");
        if metadata.len() > 0 {
            download.total = hash_file(&mut download.file, download.hash.as_mut())?;
        }
        Ok(download)
    }

    fn verified(&self) -> bool {
        self.hash.box_clone().finalize().as_ref() == self.expected
    }

    fn transfer(
        &mut self,
        directory: &Path,
        maximum_retries: u8,
        mut request: impl FnMut(u64) -> Result<Response<ureq::Body>>,
    ) -> Result<()> {
        if self.total > 0 {
            crate::log!(Info, "download", "Resuming download at {} MiB", self.total / 1_048_576);
        }
        let mut attempts = 0;
        let mut restarted = false;
        // Reuse a single block for all ranges, including after a reconnect.
        let mut buffer = vec![0; 4 * 1024 * 1024];
        loop {
            crate::progress::check_cancelled()?;
            let previous_total = self.total;
            let step = match request(self.total) {
                Ok(response) => self.receive(response, directory, &mut buffer)?,
                Err(error) => DownloadStep::Interrupted(error),
            };
            // Count consecutive failures without progress, including a body
            // that delivered new bytes before its connection was interrupted.
            if self.total > previous_total {
                attempts = 0;
            }
            match step {
                DownloadStep::Complete => return Ok(()),
                DownloadStep::More => {}
                DownloadStep::Restart => {
                    self.progress = None;
                    ensure!(
                        !restarted,
                        "firmware server repeatedly rejected resume; retry the download later"
                    );
                    restarted = true;
                    // Retry without Range. Keep the existing bytes on disk
                    // until a valid response actually supplies a replacement.
                    self.file.rewind()?;
                    self.hash.reset();
                    self.total = 0;
                    self.length = None;
                }
                DownloadStep::Interrupted(error) => {
                    self.progress = None;
                    crate::progress::check_cancelled()?;
                    if attempts >= maximum_retries || !retryable_download(&error) {
                        return Err(error);
                    }
                    let delay = 1u64 << attempts;
                    attempts += 1;
                    crate::log!(Warning, "download", "{error:#}; retrying in {delay} s");
                    for _ in 0..delay * 10 {
                        crate::progress::check_cancelled()?;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
    }

    // Only request/body interruptions can be retried. Metadata, disk and
    // checksum errors abort without reusing an uncertain file/hash position.
    fn receive(
        &mut self,
        mut response: Response<ureq::Body>,
        directory: &Path,
        buffer: &mut [u8],
    ) -> Result<DownloadStep> {
        let status = response.status();
        match status {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT => {}
            StatusCode::RANGE_NOT_SATISFIABLE if self.total > 0 => {
                return Ok(DownloadStep::Restart);
            }
            _ => {
                return Ok(DownloadStep::Interrupted(
                    ureq::Error::StatusCode(status.as_u16()).into(),
                ));
            }
        }
        let headers = response.headers();
        for field in ["Content-Length", "Content-Range"] {
            ensure!(
                headers.get_all(field).iter().nth(1).is_none(),
                "multiple firmware {field} headers"
            );
        }
        ensure!(
            headers
                .get_all("content-encoding")
                .iter()
                .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity")),
            "firmware response uses unsupported Content-Encoding"
        );
        let content_length = headers
            .get("content-length")
            .map(|v| decimal(v.to_str()?, "Content-Length"))
            .transpose()?;
        ensure!(
            status != StatusCode::OK || !headers.contains_key("content-range"),
            "full firmware response contains Content-Range"
        );
        if self.total > 0 && status == StatusCode::OK {
            // Some Apple servers return 200 with the original length but only
            // the requested suffix. Restart without Range rather than consume it.
            return Ok(DownloadStep::Restart);
        }
        let (expected_end, expected_length) = if status == StatusCode::PARTIAL_CONTENT {
            let range = headers
                .get("content-range")
                .context("partial firmware response has no Content-Range")?
                .to_str()?;
            let (start, end, length) = content_range(range)?;
            ensure!(start == self.total, "firmware resume offset mismatch");
            ensure!(
                content_length.is_none_or(|n| n == end - start + 1),
                "firmware Content-Length disagrees with Content-Range"
            );
            (Some(end + 1), Some(length))
        } else {
            (content_length, content_length)
        };
        if let Some(length) = expected_length {
            ensure!(
                self.length.is_none_or(|previous| previous == length),
                "firmware total length changed during download"
            );
            self.length = Some(length);
            if self.progress.is_none() {
                crate::storage::require(
                    directory,
                    length.saturating_sub(self.file.metadata()?.len()),
                )?;
            }
        }
        self.receive_body(response.body_mut().as_reader(), expected_end, expected_length, buffer)
    }

    fn receive_body(
        &mut self,
        mut reader: impl Read,
        expected_end: Option<u64>,
        expected_length: Option<u64>,
        buffer: &mut [u8],
    ) -> Result<DownloadStep> {
        let mut progress = self.progress.take().unwrap_or_else(|| {
            crate::progress::Progress::new("IPSW download", expected_length, self.total)
        });
        // Read TLS records directly into the next disk block.
        let mut filled = 0;
        let read_error = loop {
            if let Err(error) = crate::progress::check_cancelled() {
                break Some(error);
            }
            let n = match reader.read(&mut buffer[filled..]) {
                Ok(n) => n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => break Some(error),
            };
            if n == 0 {
                break expected_end.filter(|&end| end != self.total).map(|_| {
                    io::Error::new(ErrorKind::UnexpectedEof, "truncated firmware download")
                });
            }
            let next = self.total.checked_add(n as u64).context("firmware size overflow")?;
            ensure!(
                expected_end.is_none_or(|end| next <= end),
                "firmware response exceeds its declared range"
            );
            if self.total == 0 {
                crate::progress::check_cancelled()?;
                self.file.set_len(0)?;
            }
            self.hash.update(&buffer[filled..filled + n]);
            filled += n;
            if filled == buffer.len() {
                self.file.write_all(buffer)?;
                filled = 0;
            }
            self.total = next;
            progress.advance(n as u64);
        };
        // Persist the bytes already hashed before the outer loop retries a read.
        self.file.write_all(&buffer[..filled])?;
        if let Some(error) = read_error {
            crate::progress::check_cancelled()?;
            return Ok(DownloadStep::Interrupted(error.into()));
        }
        if expected_length.is_some_and(|length| self.total < length) {
            // A server-imposed range limit is still the same transfer.
            self.progress = Some(progress);
            return Ok(DownloadStep::More);
        }
        if !self.verified() {
            // Retain the lock while discarding corrupt bytes.
            ensure!(self.total != 0, "empty firmware response");
            self.file.set_len(0)?;
            anyhow::bail!("firmware checksum mismatch; partial download reset");
        }
        if self.total == 0 {
            // A trusted checksum for the empty file must not publish old bytes.
            self.file.set_len(0)?;
        }
        progress.finish();
        Ok(DownloadStep::Complete)
    }
}

fn content_range(value: &str) -> Result<(u64, u64, u64)> {
    let (range, length) = value
        .strip_prefix("bytes ")
        .context("invalid Content-Range unit")?
        .split_once('/')
        .context("invalid Content-Range")?;
    let (start, end) = range.split_once('-').context("invalid Content-Range interval")?;
    let (start, end, length) = (
        decimal(start, "Content-Range start")?,
        decimal(end, "Content-Range end")?,
        decimal(length, "Content-Range length")?,
    );
    ensure!(start <= end && end < length, "invalid Content-Range bounds");
    Ok((start, end, length))
}

fn decimal(value: &str, field: &str) -> Result<u64> {
    ensure!(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid firmware {field}"
    );
    value.parse().with_context(|| format!("invalid firmware {field}"))
}

#[cfg(test)]
#[path = "../../tests/unit/net/partial_download.rs"]
mod tests;
