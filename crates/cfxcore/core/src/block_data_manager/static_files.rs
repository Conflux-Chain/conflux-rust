// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use cfx_types::H256;
use flate2::{
    read::DeflateDecoder, write::DeflateEncoder, Compression,
};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use parking_lot::{Mutex, RwLock};

const SEG_MAGIC_V1: &[u8; 8] = b"CFXSF001";
const IDX_MAGIC_V1: &[u8; 8] = b"CFXSI001";
const SEG_MAGIC_V2: &[u8; 8] = b"CFXSF002";
const IDX_MAGIC_V2: &[u8; 8] = b"CFXSI002";
const IDX_HEADER_SIZE: u64 = 16; // magic (8) + entry_count (8)
const IDX_ENTRY_SIZE_V1: u64 = 44; // key (32) + offset (8) + len (4)
const IDX_ENTRY_SIZE_V2: u64 = 48; // key (32) + frame_offset (8) + in_frame_offset (4) + raw_len (4)
const FRAME_HEADER_SIZE: usize = 8; // compressed_len (4) + raw_len (4)
const FRAME_TARGET_RAW_BYTES: usize = 64 * 1024;
const FROZEN_META_FILE: &str = "frozen_era.meta";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegmentVersion {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StaticFileKind {
    Headers,
    Bodies,
    Receipts,
    Traces,
    TxIndices,
}

impl StaticFileKind {
    pub fn prefix(self) -> &'static str {
        match self {
            StaticFileKind::Headers => "headers",
            StaticFileKind::Bodies => "bodies",
            StaticFileKind::Receipts => "receipts",
            StaticFileKind::Traces => "traces",
            StaticFileKind::TxIndices => "tx_indices",
        }
    }

    fn from_prefix(s: &str) -> Option<Self> {
        match s {
            "headers" => Some(StaticFileKind::Headers),
            "bodies" => Some(StaticFileKind::Bodies),
            "receipts" => Some(StaticFileKind::Receipts),
            "traces" => Some(StaticFileKind::Traces),
            "tx_indices" => Some(StaticFileKind::TxIndices),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FreezeStats {
    pub era_id: u64,
    pub headers: usize,
    pub bodies: usize,
    pub receipts: usize,
    pub traces: usize,
    pub tx_indices: usize,
}

struct SegmentReader {
    era_id: u64,
    version: SegmentVersion,
    entry_count: u64,
    min_key: [u8; 32],
    max_key: [u8; 32],
    #[cfg(unix)]
    seg_file: File,
    #[cfg(unix)]
    idx_file: File,
    #[cfg(not(unix))]
    seg_file: Mutex<File>,
    #[cfg(not(unix))]
    idx_file: Mutex<File>,
    /// Single-frame cache avoiding redundant decompression on sequential reads.
    last_frame: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
}

impl SegmentReader {
    fn read_idx_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.idx_file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = self.idx_file.lock();
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }

    fn read_seg_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.seg_file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = self.seg_file.lock();
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }

    fn open(era_id: u64, seg_path: &Path, idx_path: &Path) -> io::Result<Self> {
        let seg_file = File::open(seg_path)?;
        let idx_file = File::open(idx_path)?;

        let mut seg_hdr = [0u8; 8];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            seg_file.read_exact_at(&mut seg_hdr, 0)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Read;
            let mut sf = &seg_file;
            sf.read_exact(&mut seg_hdr)?;
        }
        let version = match &seg_hdr {
            SEG_MAGIC_V1 => SegmentVersion::V1,
            SEG_MAGIC_V2 => SegmentVersion::V2,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid static file segment magic",
                ));
            }
        };

        let mut idx_hdr = [0u8; IDX_HEADER_SIZE as usize];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            idx_file.read_exact_at(&mut idx_hdr, 0)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Read;
            let mut ix = &idx_file;
            ix.read_exact(&mut idx_hdr)?;
        }
        let expected_idx_magic = match version {
            SegmentVersion::V1 => IDX_MAGIC_V1,
            SegmentVersion::V2 => IDX_MAGIC_V2,
        };
        if &idx_hdr[..8] != expected_idx_magic {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid static file index magic",
            ));
        }
        let entry_size = match version {
            SegmentVersion::V1 => IDX_ENTRY_SIZE_V1,
            SegmentVersion::V2 => IDX_ENTRY_SIZE_V2,
        };
        let entry_count = u64::from_le_bytes(idx_hdr[8..16].try_into().unwrap());
        let expected_idx_len = IDX_HEADER_SIZE + entry_count * entry_size;
        let actual_idx_len = idx_file.metadata()?.len();
        if actual_idx_len < expected_idx_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated static file index",
            ));
        }

        #[cfg(unix)]
        let mut reader = Self {
            era_id,
            version,
            entry_count,
            min_key: [0u8; 32],
            max_key: [0u8; 32],
            seg_file,
            idx_file,
            last_frame: Mutex::new(None),
        };
        #[cfg(not(unix))]
        let mut reader = Self {
            era_id,
            version,
            entry_count,
            min_key: [0u8; 32],
            max_key: [0u8; 32],
            seg_file: Mutex::new(seg_file),
            idx_file: Mutex::new(idx_file),
            last_frame: Mutex::new(None),
        };

        if entry_count > 0 {
            let min_key = reader.read_index_key(0)?;
            let max_key = reader.read_index_key(entry_count - 1)?;
            reader.min_key = min_key;
            reader.max_key = max_key;
        }
        Ok(reader)
    }

    #[inline]
    fn entry_size(&self) -> u64 {
        match self.version {
            SegmentVersion::V1 => IDX_ENTRY_SIZE_V1,
            SegmentVersion::V2 => IDX_ENTRY_SIZE_V2,
        }
    }

    #[inline]
    fn read_index_key(&self, idx: u64) -> io::Result<[u8; 32]> {
        let mut key = [0u8; 32];
        self.read_idx_at(IDX_HEADER_SIZE + idx * self.entry_size(), &mut key)?;
        Ok(key)
    }

    #[inline]
    fn read_index_entry_v1(&self, idx: u64) -> io::Result<([u8; 32], u64, u32)> {
        let mut rec = [0u8; IDX_ENTRY_SIZE_V1 as usize];
        self.read_idx_at(IDX_HEADER_SIZE + idx * IDX_ENTRY_SIZE_V1, &mut rec)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&rec[0..32]);
        let offset = u64::from_le_bytes(rec[32..40].try_into().unwrap());
        let len = u32::from_le_bytes(rec[40..44].try_into().unwrap());
        Ok((key, offset, len))
    }

    #[inline]
    fn read_index_entry_v2(
        &self, idx: u64,
    ) -> io::Result<([u8; 32], u64, u32, u32)> {
        let mut rec = [0u8; IDX_ENTRY_SIZE_V2 as usize];
        self.read_idx_at(IDX_HEADER_SIZE + idx * IDX_ENTRY_SIZE_V2, &mut rec)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&rec[0..32]);
        let frame_offset = u64::from_le_bytes(rec[32..40].try_into().unwrap());
        let in_frame_offset =
            u32::from_le_bytes(rec[40..44].try_into().unwrap());
        let raw_len = u32::from_le_bytes(rec[44..48].try_into().unwrap());
        Ok((key, frame_offset, in_frame_offset, raw_len))
    }

    fn read_frame_decompressed(&self, frame_offset: u64) -> io::Result<Arc<Vec<u8>>> {
        if let Some((cached_off, ref data)) = *self.last_frame.lock() {
            if cached_off == frame_offset {
                return Ok(data.clone());
            }
        }
        let mut hdr = [0u8; FRAME_HEADER_SIZE];
        self.read_seg_at(frame_offset, &mut hdr)?;
        let compressed_len =
            u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let raw_len =
            u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        let mut compressed = vec![0u8; compressed_len];
        self.read_seg_at(frame_offset + FRAME_HEADER_SIZE as u64, &mut compressed)?;
        let mut decoder = DeflateDecoder::new(&compressed[..]);
        let mut raw = Vec::with_capacity(raw_len);
        io::Read::read_to_end(&mut decoder, &mut raw)?;
        if raw.len() != raw_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed static file frame length mismatch",
            ));
        }
        let arc = Arc::new(raw);
        *self.last_frame.lock() = Some((frame_offset, arc.clone()));
        Ok(arc)
    }

    fn get(&self, target: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
        if self.entry_count == 0
            || *target < self.min_key
            || *target > self.max_key
        {
            return Ok(None);
        }

        let mut lo = 0u64;
        let mut hi = self.entry_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.version {
                SegmentVersion::V1 => {
                    let (k, offset, len) = self.read_index_entry_v1(mid)?;
                    match k.cmp(target) {
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                        std::cmp::Ordering::Equal => {
                            let mut buf = vec![0u8; len as usize];
                            self.read_seg_at(offset, &mut buf)?;
                            return Ok(Some(buf));
                        }
                    }
                }
                SegmentVersion::V2 => {
                    let (k, frame_offset, in_frame_offset, raw_len) =
                        self.read_index_entry_v2(mid)?;
                    match k.cmp(target) {
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                        std::cmp::Ordering::Equal => {
                            let frame =
                                self.read_frame_decompressed(frame_offset)?;
                            let start = in_frame_offset as usize;
                            let end = start + raw_len as usize;
                            if end > frame.len() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "static file record out of frame bounds",
                                ));
                            }
                            return Ok(Some(frame[start..end].to_vec()));
                        }
                    }
                }
            }
        }
        Ok(None)
    }
}

fn parse_idx_filename(name: &str) -> Option<(StaticFileKind, u64)> {
    let stem = name.strip_suffix(".idx")?;
    let (prefix, era_str) = stem.rsplit_once('_')?;
    let kind = StaticFileKind::from_prefix(prefix)?;
    let era_id = era_str.parse::<u64>().ok()?;
    Some((kind, era_id))
}

fn segment_paths(
    dir: &Path, kind: StaticFileKind, era_id: u64,
) -> (PathBuf, PathBuf) {
    let base = format!("{}_{:06}", kind.prefix(), era_id);
    (
        dir.join(format!("{}.seg", base)),
        dir.join(format!("{}.idx", base)),
    )
}

/// Append-only segmented cold-storage freezer (§3.5) for immutable historical
/// era data (`headers`, `bodies`, `receipts`, `traces`, `tx_indices`).
pub struct StaticFileStore {
    dir: PathBuf,
    segments: RwLock<HashMap<StaticFileKind, Vec<Arc<SegmentReader>>>>,
    /// Next era ID that has not yet been frozen (0 if none frozen yet).
    next_era_to_freeze: AtomicU64,
}

impl MallocSizeOf for StaticFileStore {
    fn size_of(&self, _ops: &mut MallocSizeOfOps) -> usize {
        self.segments
            .read()
            .values()
            .map(|v| v.len() * std::mem::size_of::<SegmentReader>())
            .sum()
    }
}

impl StaticFileStore {
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;

        let mut segments: HashMap<StaticFileKind, Vec<Arc<SegmentReader>>> =
            HashMap::new();
        let mut max_seen_era: Option<u64> = None;

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            // Ignore interrupted temp files left behind by a crash.
            if name.ends_with(".tmp") {
                continue;
            }
            let Some((kind, era_id)) = parse_idx_filename(name) else {
                continue;
            };
            let (seg_path, idx_path) = segment_paths(dir, kind, era_id);
            if !seg_path.exists() {
                continue;
            }
            let reader = Arc::new(SegmentReader::open(
                era_id, &seg_path, &idx_path,
            )?);
            segments.entry(kind).or_default().push(reader);
            max_seen_era = Some(max_seen_era.map_or(era_id, |m| m.max(era_id)));
        }

        // Sort segments newest-era-first for faster lookups of recent cold data.
        for list in segments.values_mut() {
            list.sort_unstable_by(|a, b| b.era_id.cmp(&a.era_id));
        }

        let meta_path = dir.join(FROZEN_META_FILE);
        let next_era_from_meta = if meta_path.exists() {
            let bytes = fs::read(&meta_path)?;
            if bytes.len() == 8 {
                Some(u64::from_be_bytes(bytes[..8].try_into().unwrap()))
            } else {
                None
            }
        } else {
            None
        };

        let next_era_to_freeze = next_era_from_meta
            .unwrap_or_else(|| max_seen_era.map_or(0, |m| m + 1));

        Ok(Self {
            dir: dir.to_path_buf(),
            segments: RwLock::new(segments),
            next_era_to_freeze: AtomicU64::new(next_era_to_freeze),
        })
    }

    pub fn dir(&self) -> &Path { &self.dir }

    pub fn next_era_to_freeze(&self) -> u64 {
        self.next_era_to_freeze.load(Ordering::Acquire)
    }

    pub fn mark_era_frozen(&self, era_id: u64) -> io::Result<()> {
        let next_era = era_id + 1;
        let current = self.next_era_to_freeze.load(Ordering::Acquire);
        if next_era <= current {
            return Ok(());
        }
        let meta_path = self.dir.join(FROZEN_META_FILE);
        let tmp_path = self.dir.join(format!("{}.tmp", FROZEN_META_FILE));
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&next_era.to_be_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &meta_path)?;
        self.next_era_to_freeze.store(next_era, Ordering::Release);
        Ok(())
    }

    /// Atomically write a sorted, deduplicated era segment for `kind`.
    /// Returns the number of records written.
    pub fn write_era_segment(
        &self, kind: StaticFileKind, era_id: u64,
        mut entries: Vec<([u8; 32], Vec<u8>)>,
    ) -> io::Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|a, b| a.0 == b.0);

        let (seg_path, idx_path) = segment_paths(&self.dir, kind, era_id);
        let seg_tmp = seg_path.with_extension("seg.tmp");
        let idx_tmp = idx_path.with_extension("idx.tmp");

        let mut seg_writer = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&seg_tmp)?,
        );
        seg_writer.write_all(SEG_MAGIC_V2)?;
        let mut frame_offset = SEG_MAGIC_V2.len() as u64;

        let mut idx_writer = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&idx_tmp)?,
        );
        idx_writer.write_all(IDX_MAGIC_V2)?;
        idx_writer.write_all(&(entries.len() as u64).to_le_bytes())?;

        let mut frame_raw: Vec<u8> = Vec::with_capacity(FRAME_TARGET_RAW_BYTES);
        let mut pending_idx: Vec<([u8; 32], u32, u32)> = Vec::new();

        let flush_frame =
            |frame_raw: &mut Vec<u8>,
             pending_idx: &mut Vec<([u8; 32], u32, u32)>,
             frame_offset: &mut u64,
             seg_writer: &mut BufWriter<File>,
             idx_writer: &mut BufWriter<File>|
             -> io::Result<()> {
                if pending_idx.is_empty() {
                    return Ok(());
                }
                let raw_len = u32::try_from(frame_raw.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "static file frame exceeds u32::MAX",
                    )
                })?;
                let mut encoder =
                    DeflateEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(frame_raw)?;
                let compressed = encoder.finish()?;
                let compressed_len =
                    u32::try_from(compressed.len()).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "compressed static file frame exceeds u32::MAX",
                        )
                    })?;

                let this_frame_offset = *frame_offset;
                seg_writer.write_all(&compressed_len.to_le_bytes())?;
                seg_writer.write_all(&raw_len.to_le_bytes())?;
                seg_writer.write_all(&compressed)?;
                *frame_offset +=
                    FRAME_HEADER_SIZE as u64 + compressed.len() as u64;

                for (k, in_frame_off, rec_len) in pending_idx.drain(..) {
                    idx_writer.write_all(&k)?;
                    idx_writer.write_all(&this_frame_offset.to_le_bytes())?;
                    idx_writer.write_all(&in_frame_off.to_le_bytes())?;
                    idx_writer.write_all(&rec_len.to_le_bytes())?;
                }
                frame_raw.clear();
                Ok(())
            };

        for (key, payload) in &entries {
            let len = u32::try_from(payload.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "static file record exceeds u32::MAX",
                )
            })?;
            if !frame_raw.is_empty()
                && frame_raw.len() + payload.len() > FRAME_TARGET_RAW_BYTES
            {
                flush_frame(
                    &mut frame_raw,
                    &mut pending_idx,
                    &mut frame_offset,
                    &mut seg_writer,
                    &mut idx_writer,
                )?;
            }
            let in_frame_off = u32::try_from(frame_raw.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "static file in-frame offset exceeds u32::MAX",
                )
            })?;
            frame_raw.extend_from_slice(payload);
            pending_idx.push((*key, in_frame_off, len));
        }
        flush_frame(
            &mut frame_raw,
            &mut pending_idx,
            &mut frame_offset,
            &mut seg_writer,
            &mut idx_writer,
        )?;

        let seg_file = seg_writer.into_inner()?;
        seg_file.sync_all()?;
        drop(seg_file);

        let idx_file = idx_writer.into_inner()?;
        idx_file.sync_all()?;
        drop(idx_file);

        fs::rename(&seg_tmp, &seg_path)?;
        fs::rename(&idx_tmp, &idx_path)?;

        let reader =
            Arc::new(SegmentReader::open(era_id, &seg_path, &idx_path)?);
        let mut segments = self.segments.write();
        let list = segments.entry(kind).or_default();
        list.retain(|r| r.era_id != era_id);
        list.push(reader);
        list.sort_unstable_by(|a, b| b.era_id.cmp(&a.era_id));

        Ok(entries.len())
    }

    pub fn get(&self, kind: StaticFileKind, key: &H256) -> Option<Vec<u8>> {
        let target: [u8; 32] = key.0;
        let readers: Vec<Arc<SegmentReader>> =
            self.segments.read().get(&kind)?.clone();
        for reader in readers {
            match reader.get(&target) {
                Ok(Some(val)) => return Some(val),
                Ok(None) => {}
                Err(e) => {
                    warn!(
                        "static_files read error kind={:?} era={} key={:?}: {:?}",
                        kind, reader.era_id, key, e
                    );
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_data_manager::{
        db_manager::DBManager, BlockExecutionResult,
        BlockExecutionResultWithEpoch, BlockTracesWithEpoch, DataVersionTuple,
    };
    use crate::pow::PowComputer;
    use cfx_execute_helper::exec_tracer::{
        BlockExecTraces, TransactionExecTraces,
    };
    use cfx_internal_common::DatabaseEncodable;
    use primitives::{
        block::Block,
        block_header::BlockHeaderBuilder,
        receipt::{BlockReceipts, Receipt, TransactionStatus},
        TransactionIndex,
    };
    use std::sync::Arc;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "{}_{}_{}",
                prefix,
                std::process::id(),
                rand::random::<u64>()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path { &self.0 }
    }

    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn key_u64(n: u64) -> H256 {
        let mut h = H256::zero();
        h.as_bytes_mut()[24..32].copy_from_slice(&n.to_be_bytes());
        h
    }

    #[test]
    fn test_static_files_write_read_reopen_and_atomic_tmp_cleanup() {
        let dir = TempDir::new("cfx_static_files_test");
        let store = StaticFileStore::open(dir.path()).unwrap();

        let kinds = [
            StaticFileKind::Headers,
            StaticFileKind::Bodies,
            StaticFileKind::Receipts,
            StaticFileKind::Traces,
            StaticFileKind::TxIndices,
        ];
        for era in 0..2u64 {
            for (ki, &kind) in kinds.iter().enumerate() {
                let mut entries = Vec::new();
                for i in 0..20u64 {
                    let k = key_u64(era * 1000 + ki as u64 * 100 + i);
                    let v = format!("{}-{}-{}", kind.prefix(), era, i).into_bytes();
                    entries.push((k.0, v));
                }
                // Include a duplicate key to test dedup.
                entries.push(entries[0].clone());
                let written = store.write_era_segment(kind, era, entries).unwrap();
                assert_eq!(written, 20);
            }
            store.mark_era_frozen(era).unwrap();
        }

        // Simulate crash-leftover .tmp files.
        fs::write(dir.path().join("headers_000002.seg.tmp"), b"partial").unwrap();
        fs::write(dir.path().join("headers_000002.idx.tmp"), b"partial").unwrap();
        drop(store);

        let reopened = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(reopened.next_era_to_freeze(), 2);

        for era in 0..2u64 {
            for (ki, &kind) in kinds.iter().enumerate() {
                for i in 0..20u64 {
                    let k = key_u64(era * 1000 + ki as u64 * 100 + i);
                    let expected =
                        format!("{}-{}-{}", kind.prefix(), era, i).into_bytes();
                    assert_eq!(reopened.get(kind, &k), Some(expected));
                }
                assert_eq!(reopened.get(kind, &key_u64(999_999)), None);
            }
        }
    }

    #[test]
    fn test_db_manager_transparent_fallback_after_hot_prune() {
        let dir = TempDir::new("cfx_static_fallback_test");
        let db_dir = dir.path().join("sqlite");
        let sf_dir = dir.path().join("static_files");

        let pow = Arc::new(PowComputer::new(true));
        let mut db_man = DBManager::new_from_sqlite(&db_dir, pow);
        let store = Arc::new(StaticFileStore::open(&sf_dir).unwrap());
        db_man.set_static_files(store.clone());

        let header = BlockHeaderBuilder::new().with_height(42).build();
        let block_hash = header.hash();
        let block = Block::new(header.clone(), Vec::new());

        let exec_res: BlockExecutionResultWithEpoch = DataVersionTuple(
            H256::from_low_u64_be(1),
            BlockExecutionResult {
                block_receipts: Arc::new(BlockReceipts {
                    receipts: vec![Receipt {
                        accumulated_gas_used: 21000.into(),
                        gas_fee: 0.into(),
                        gas_sponsor_paid: false,
                        log_bloom: Default::default(),
                        logs: Vec::new(),
                        outcome_status: TransactionStatus::Success,
                        storage_sponsor_paid: false,
                        storage_collateralized: Vec::new(),
                        storage_released: Vec::new(),
                        burnt_gas_fee: None,
                    }],
                    block_number: 42,
                    secondary_reward: 0.into(),
                    tx_execution_error_messages: vec![String::new()],
                }),
                bloom: Default::default(),
            },
        );

        let traces: BlockTracesWithEpoch = DataVersionTuple(
            H256::from_low_u64_be(1),
            BlockExecTraces(vec![TransactionExecTraces(Vec::new())]),
        );

        let tx_hash = H256::from_low_u64_be(0xabcd);
        let tx_index = TransactionIndex {
            block_hash,
            real_index: 0,
            is_phantom: false,
            rpc_index: Some(0),
        };

        // Insert into hot DB.
        db_man.insert_block_header_to_db(&header);
        db_man.insert_block_body_to_db(&block);
        db_man.insert_block_execution_result_to_db(&block_hash, &exec_res);
        db_man.insert_block_traces_to_db(&block_hash, &traces);
        db_man.insert_transaction_index_to_db(&tx_hash, &tx_index);

        // Freeze raw bytes into static files.
        store
            .write_era_segment(
                StaticFileKind::Headers,
                0,
                vec![(
                    block_hash.0,
                    db_man.raw_block_header_from_db(&block_hash).unwrap().to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::Bodies,
                0,
                vec![(
                    block_hash.0,
                    db_man.raw_block_body_from_db(&block_hash).unwrap().to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::Receipts,
                0,
                vec![(
                    block_hash.0,
                    db_man
                        .raw_block_execution_result_from_db(&block_hash)
                        .unwrap()
                        .to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::Traces,
                0,
                vec![(
                    block_hash.0,
                    db_man.raw_block_traces_from_db(&block_hash).unwrap().to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::TxIndices,
                0,
                vec![(
                    tx_hash.0,
                    db_man
                        .raw_transaction_index_from_db(&tx_hash)
                        .unwrap()
                        .to_vec(),
                )],
            )
            .unwrap();
        store.mark_era_frozen(0).unwrap();

        // Delete everything from hot DB.
        db_man.remove_block_header_from_db(&block_hash);
        db_man.remove_block_body_from_db(&block_hash);
        db_man.remove_block_execution_result_from_db(&block_hash);
        db_man.remove_block_trace_from_db(&block_hash);
        db_man.remove_transaction_index_from_db(&tx_hash);

        // Verify transparent fallback reads succeed identically.
        let got_header = db_man.block_header_from_db(&block_hash).expect("header");
        assert_eq!(got_header.hash(), block_hash);
        assert_eq!(got_header.height(), 42);

        let got_body = db_man.block_body_from_db(&block_hash).expect("body");
        assert_eq!(got_body.len(), 0);

        let got_exec = db_man
            .block_execution_result_from_db(&block_hash)
            .expect("exec_res");
        assert_eq!(got_exec.db_encode(), exec_res.db_encode());

        let got_traces = db_man.block_traces_from_db(&block_hash).expect("traces");
        assert_eq!(got_traces.db_encode(), traces.db_encode());

        let got_tx_idx = db_man
            .transaction_index_from_db(&tx_hash)
            .expect("tx_index");
        assert_eq!(got_tx_idx.block_hash, block_hash);
        assert_eq!(got_tx_idx.real_index, 0);
        assert_eq!(got_tx_idx.rpc_index, Some(0));
    }

    #[test]
    fn test_static_files_v2_compression_ratio_and_v1_compat() {
        let dir = TempDir::new("cfx_static_v2_compat_test");
        let store = StaticFileStore::open(dir.path()).unwrap();

        // 1. Write 500 repetitive records spanning multiple 64 KiB frames.
        let mut entries = Vec::new();
        let mut raw_total = 0usize;
        for i in 0..500u64 {
            let k = key_u64(i);
            let mut v = format!("receipt-log-prefix-{:04}-", i % 5).into_bytes();
            v.extend(std::iter::repeat(b'A' + (i % 4) as u8).take(512));
            raw_total += v.len();
            entries.push((k.0, v));
        }
        assert_eq!(
            store
                .write_era_segment(StaticFileKind::Receipts, 1, entries.clone())
                .unwrap(),
            500
        );
        let (seg_path, _) = segment_paths(dir.path(), StaticFileKind::Receipts, 1);
        let seg_len = fs::metadata(&seg_path).unwrap().len() as usize;
        assert!(
            seg_len * 100 < raw_total * 45,
            "expected <45% compression ratio, got seg_len={} vs raw_total={}",
            seg_len,
            raw_total
        );
        for (k, expected) in &entries {
            assert_eq!(store.get(StaticFileKind::Receipts, &H256(*k)).as_ref(), Some(expected));
        }
        drop(store);

        // 2. Hand-craft a legacy V1 segment (CFXSF001/CFXSI001) and verify read compat.
        let (v1_seg, v1_idx) = segment_paths(dir.path(), StaticFileKind::Headers, 0);
        let v1_key = key_u64(42).0;
        let v1_val = b"legacy-v1-header-rlp".to_vec();
        let mut seg_bytes = Vec::new();
        seg_bytes.extend_from_slice(SEG_MAGIC_V1);
        seg_bytes.extend_from_slice(&(v1_val.len() as u32).to_le_bytes());
        let payload_off = seg_bytes.len() as u64;
        seg_bytes.extend_from_slice(&v1_val);
        fs::write(&v1_seg, seg_bytes).unwrap();

        let mut idx_bytes = Vec::new();
        idx_bytes.extend_from_slice(IDX_MAGIC_V1);
        idx_bytes.extend_from_slice(&1u64.to_le_bytes());
        idx_bytes.extend_from_slice(&v1_key);
        idx_bytes.extend_from_slice(&payload_off.to_le_bytes());
        idx_bytes.extend_from_slice(&(v1_val.len() as u32).to_le_bytes());
        fs::write(&v1_idx, idx_bytes).unwrap();

        let reopened = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened.get(StaticFileKind::Headers, &H256(v1_key)),
            Some(v1_val)
        );
        for (k, expected) in &entries {
            assert_eq!(
                reopened.get(StaticFileKind::Receipts, &H256(*k)).as_ref(),
                Some(expected)
            );
        }
    }
}
