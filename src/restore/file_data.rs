//! Bounded FileData batches, payload accounting and failure handling.
use super::keys::{ImagePrefix, key_exchange};
use crate::{
    mux::{MuxStream, Session},
    net, wire,
};
use anyhow::{Result, ensure};
use std::io::Write;

pub(super) const FILE_DATA_BATCH: usize = 256 * 1024;
const DEFAULT_CHUNK: usize = 8192;
const MAX_CHUNK: usize = 128 * 1024;

#[derive(serde::Serialize)]
struct FileData<'a> {
    #[serde(rename = "FileData", serialize_with = "serialize_bytes")]
    bytes: &'a [u8],
}

fn serialize_bytes<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

pub(super) struct FileDataWriter<'a> {
    pub(super) progress: crate::progress::Progress,
    pub(super) stream: &'a mut MuxStream,
    session: &'a Session,
    assets: &'a net::AssetClient,
    pub(super) pending: Vec<u8>,
    pub(super) pending_payload: u64,
    chunk_size: usize,
    // Bytes still owed on the wire for the first, partially sent plist.
    frame_tail: usize,
    pub(super) prefix: ImagePrefix,
    pub(super) key_requests: usize,
    failed: bool,
}

impl<'a> FileDataWriter<'a> {
    pub(super) fn new(
        stream: &'a mut MuxStream,
        session: &'a Session,
        assets: &'a net::AssetClient,
        name: &str,
        total: Option<u64>,
        requested: u64,
    ) -> Self {
        let chunk_size = if requested == 0 {
            DEFAULT_CHUNK
        } else {
            requested.min(MAX_CHUNK as u64) as usize
        };
        Self {
            progress: crate::progress::Progress::new(format!("Transferring {name}"), total, 0),
            stream,
            session,
            assets,
            pending: Vec::with_capacity(FILE_DATA_BATCH + chunk_size),
            pending_payload: 0,
            chunk_size,
            frame_tail: 0,
            prefix: ImagePrefix::Collecting(Vec::new()),
            key_requests: 0,
            failed: false,
        }
    }

    fn write_chunk(&mut self, data: &[u8]) -> Result<usize> {
        let first = self.progress.completed() == 0;
        // Keep the initial AEA exchange small even with a large DataChunkSize.
        let mut n = data.len().min(self.chunk_size);
        if let ImagePrefix::Collecting(prefix) = &self.prefix
            && (!prefix.is_empty() || data.starts_with(b"AEA1"))
        {
            n = n.min(DEFAULT_CHUNK);
        }
        let header_ready = self.prefix.observe(&data[..n])?;
        // Serialize the borrowed payload straight into the batch. No mutable
        // plist shape or intermediate payload allocation needs to be maintained.
        wire::append_binary(&mut self.pending, &FileData { bytes: &data[..n] })?;
        self.pending_payload += n as u64;
        // Amortize synchronous USB writes across the negotiated plist frames.
        // Deliver the prefix immediately so a device waiting for an AEA key
        // can make its request before the next batch has accumulated.
        if first || matches!(self.prefix, ImagePrefix::Collecting(_)) || header_ready {
            self.flush_pending(true)?;
        } else if self.pending.len() >= FILE_DATA_BATCH {
            // Retain less than one mux packet for the next batch. Plist frames
            // may span mux packets; prefix/key exchanges still flush in full.
            self.flush_pending(false)?;
        }
        if self.prefix.is_aea() {
            // A large image has more writes on which either mux can yield to
            // a key request. Only short or unsized transfers need a blocking
            // probe before the device could receive FileDataDone.
            let probe = (first || header_ready)
                && self.key_requests == 0
                && self.progress.remaining().is_none_or(|left| left <= FILE_DATA_BATCH as u64);
            if probe || self.stream.has_pending_input()? {
                let sent = self.exchange_keys(0)?;
                self.consume(sent);
            }
        }
        Ok(n)
    }

    // Walk our own length-prefixed frames only when a batch or reply splits
    // one. Nothing from the peer is used to calculate these offsets.
    fn frame_end(&self, written: usize) -> usize {
        let mut end = self.frame_tail;
        while end < written {
            let size = u32::from_be_bytes(self.pending[end..end + 4].try_into().unwrap());
            end += 4 + size as usize;
        }
        end
    }

    /// An inline response completes only the frame already in flight. A
    /// separate DataPort leaves the pending file bytes untouched.
    fn exchange_keys(&mut self, mut written: usize) -> Result<usize> {
        self.progress.report();
        let end = self.frame_end(written);
        key_exchange(
            self.stream,
            self.session,
            &mut self.key_requests,
            |stream| {
                if written < end {
                    stream.write_all(&self.pending[written..end])?;
                    written = end;
                }
                Ok(())
            },
            |request| self.prefix.response(request, self.assets),
        )?;
        Ok(written)
    }

    fn send_pending(&mut self, limit: usize) -> Result<usize> {
        let _trace = crate::logging::firmware_transfer();
        if !self.prefix.is_aea() {
            self.stream.write_all(&self.pending[..limit])?;
            return Ok(limit);
        }
        let mut written = 0;
        while written < limit {
            match self.stream.write_until_input(&self.pending[written..limit])? {
                Some(sent) => written += sent,
                None => written = self.exchange_keys(written)?,
            }
        }
        Ok(written)
    }

    fn flush_pending(&mut self, complete: bool) -> Result<()> {
        let limit = if complete {
            self.pending.len()
        } else {
            self.pending.len() / crate::mux::MAX_PAYLOAD * crate::mux::MAX_PAYLOAD
        };
        if limit == 0 {
            return Ok(());
        }
        match self.send_pending(limit) {
            Ok(sent) => self.consume(sent),
            Err(error) => {
                // A failed write may have sent a partial batch. Never replay it.
                self.pending.clear();
                self.pending_payload = 0;
                return Err(error);
            }
        }
        Ok(())
    }

    fn consume(&mut self, sent: usize) {
        if sent == 0 {
            return;
        }
        self.frame_tail = if sent == self.pending.len() {
            0
        } else {
            self.frame_end(sent) - sent
        };
        self.pending.drain(..sent);
        // Remaining wire bytes bound the unsent payload from above. This
        // keeps progress conservative without storing per-frame metadata;
        // a full flush reports the exact payload count, including the tail.
        let payload = self.pending_payload.saturating_sub(self.pending.len() as u64);
        self.pending_payload -= payload;
        self.progress.advance(payload);
    }

    pub(super) fn finish(mut self) -> Result<()> {
        ensure!(!self.failed, "file transfer already failed");
        self.flush_pending(true)?;

        if self.prefix.is_aea() && self.stream.has_pending_input()? {
            self.exchange_keys(0)?;
        }
        wire::send(&mut self.pending, &wire::dict([("FileDataDone", true.into())]))?;
        self.flush_pending(true)?;
        self.progress.finish();
        Ok(())
    }
}

impl Write for FileDataWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.failed {
            return Err(std::io::Error::other("file transfer already failed"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let result = self.write_chunk(data);
        self.failed = result.is_err();
        result.map_err(std::io::Error::other)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.failed {
            return Err(std::io::Error::other("file transfer already failed"));
        }
        let result = self.flush_pending(true).and_then(|()| Ok(self.stream.flush()?));
        self.failed = result.is_err();
        result.map_err(std::io::Error::other)
    }
}

pub(super) fn send_file_data(
    out: &mut MuxStream,
    session: &Session,
    assets: &net::AssetClient,
    name: &str,
    input: &[u8],
    requested: u64,
) -> Result<()> {
    let mut writer =
        FileDataWriter::new(out, session, assets, name, Some(input.len() as u64), requested);
    writer.write_all(input)?;
    writer.finish()
}

#[cfg(test)]
#[path = "../../tests/unit/restore/file_data.rs"]
mod tests;
