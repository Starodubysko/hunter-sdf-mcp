//! `.sdfdata` package discovery, chunked/paged extraction and payload assembly.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use flate2::read::ZlibDecoder;
use thiserror::Error;

use crate::decompress::{CompressionCodec, DecompressError, Decompressor, KeyRing};

use super::toc::{AssetKind, ChunkPages, SdfChunk, SdfEntry, SdfTocHeader};

/// Default per-entry uncompressed memory limit enforced during extraction.
pub const DEFAULT_MAX_ENTRY_BYTES: usize = 256 * 1024 * 1024;
const PAGE_SIZE: u64 = 0x10000;
const CHUNK_PREALLOC_CAP: usize = 16 * 1024 * 1024;
const MAX_DISCOVERY_DEPTH: usize = 6;
const DEFAULT_C_LAYER_TAGS: [&str; 5] = ["loc", "patch", "dlc1", "dlc2", "dlc3"];

/// Errors raised while reading `.sdfdata` chunk pages or discovering archives.
#[derive(Debug, Error)]
pub enum ReaderError {
    #[error("missing .sdfdata package file {path} for pkg_id {pkg_id}")]
    MissingPackage { pkg_id: u16, path: PathBuf },
    #[error("embedded header index {0} out of range")]
    MissingEmbeddedHeader(u32),
    #[error("chunk size overflow in entry {0}")]
    SizeOverflow(String),
    #[error("invalid chunk page layout in entry {entry}: {detail}")]
    InvalidChunkLayout { entry: String, detail: String },
    #[error("entry {entry} requires {required} bytes, exceeding memory budget of {limit} bytes")]
    MemoryBudgetExceeded {
        entry: String,
        required: u64,
        limit: usize,
    },
    #[error("failed to allocate {bytes} bytes for entry {entry}")]
    AllocationFailed { entry: String, bytes: usize },
    #[error("decompression error while reading package: {0}")]
    Decompress(#[from] DecompressError),
    #[error("I/O error while reading .sdfdata: {0}")]
    Io(#[from] io::Error),
}

/// Extracted Snowdrop asset payload preserving optional TOC header and chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetPayload {
    entry_id: u32,
    path: String,
    kind: AssetKind,
    header: Option<Vec<u8>>,
    chunks: Vec<Vec<u8>>,
}

impl AssetPayload {
    pub fn entry_id(&self) -> u32 {
        self.entry_id
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn kind(&self) -> AssetKind {
        self.kind
    }

    pub fn header(&self) -> Option<&[u8]> {
        self.header.as_deref()
    }

    pub fn chunks(&self) -> &[Vec<u8>] {
        &self.chunks
    }

    /// Returns total assembled byte length (`header + all chunks`).
    pub fn total_len(&self) -> usize {
        let hdr_len = self.header.as_ref().map_or(0, Vec::len);
        let chunk_len: usize = self.chunks.iter().map(Vec::len).sum();
        hdr_len + chunk_len
    }

    /// Copies header and all chunks into a contiguous buffer.
    pub fn to_assembled_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len());
        if let Some(hdr) = &self.header {
            out.extend_from_slice(hdr);
        }
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    /// Consumes this payload into a single contiguous buffer (`header + chunks`).
    pub fn into_bytes(mut self) -> Vec<u8> {
        if self.header.is_none() && self.chunks.len() == 1 {
            return self.chunks.pop().expect("single chunk");
        }
        let mut out = Vec::with_capacity(self.total_len());
        if let Some(hdr) = self.header {
            out.extend_from_slice(&hdr);
        }
        for chunk in self.chunks {
            out.extend_from_slice(&chunk);
        }
        out
    }
}

/// Discovers `.sdftoc` files inside `game_dir` up to a bounded directory depth.
pub fn discover_tocs(game_dir: impl AsRef<Path>) -> io::Result<Vec<PathBuf>> {
    let root = game_dir.as_ref();
    let mut found = Vec::new();
    collect_tocs_recursive(root, 0, &mut found)?;
    found.sort();
    Ok(found)
}

fn collect_tocs_recursive(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> io::Result<()> {
    if depth > MAX_DISCOVERY_DEPTH {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for item in entries {
        let entry = item?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_dir() {
            collect_tocs_recursive(&path, depth + 1, out)?;
        } else if file_type.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sdftoc"))
        {
            out.push(path);
        }
    }
    Ok(())
}

pub(crate) struct PackageReader {
    data_dir: PathBuf,
    layer_tags: Vec<String>,
    decompressor: Decompressor,
    max_entry_bytes: usize,
}

impl PackageReader {
    pub(crate) fn new(
        data_dir: PathBuf,
        header_locales: &[String],
        oodle_path: Option<PathBuf>,
        keyfile_path: Option<PathBuf>,
        preloaded_keys: Option<KeyRing>,
        max_entry_bytes: usize,
    ) -> Self {
        let detected = detect_c_layer_tags(&data_dir);
        let layer_tags = if detected.is_empty() {
            header_locales.to_vec()
        } else {
            detected
        };
        let decompressor = match preloaded_keys {
            Some(keys) => Decompressor::with_keyring(oodle_path, keys),
            None => Decompressor::with_paths(oodle_path, keyfile_path),
        };
        Self {
            data_dir,
            layer_tags,
            decompressor,
            max_entry_bytes,
        }
    }

    pub(crate) fn layer_tags(&self) -> &[String] {
        &self.layer_tags
    }

    pub(crate) fn package_path(&self, pkg_id: u16) -> PathBuf {
        let layer = pkg_id / 1000;
        let letter = char::from(b'A'.saturating_add(layer as u8));
        if letter == 'C' && !self.layer_tags.is_empty() {
            let sub = ((pkg_id % 1000) / 100) as usize;
            if let Some(tag) = self.layer_tags.get(sub) {
                let candidate = self
                    .data_dir
                    .join(format!("sdf-C-{pkg_id:04}-{tag}.sdfdata"));
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        self.data_dir
            .join(format!("sdf-{letter}-{pkg_id:04}.sdfdata"))
    }

    fn resolve_header_slice<'a>(
        &self,
        entry: &SdfEntry,
        dds_headers: &'a [Vec<u8>],
    ) -> Result<Option<&'a [u8]>, ReaderError> {
        match entry.header_index() {
            Some(idx) => {
                let slice = dds_headers
                    .get(idx as usize)
                    .ok_or(ReaderError::MissingEmbeddedHeader(idx))?;
                Ok(Some(slice.as_slice()))
            }
            None => Ok(None),
        }
    }

    fn check_entry_budget(
        &self,
        entry: &SdfEntry,
        hdr_len: usize,
    ) -> Result<usize, ReaderError> {
        let mut total: u64 = hdr_len as u64;
        for chunk in entry.chunks() {
            total = total
                .checked_add(chunk.uncompressed_size())
                .ok_or_else(|| ReaderError::SizeOverflow(entry.path().to_string()))?;
            if total > self.max_entry_bytes as u64 {
                return Err(ReaderError::MemoryBudgetExceeded {
                    entry: entry.path().to_string(),
                    required: total,
                    limit: self.max_entry_bytes,
                });
            }
        }
        usize::try_from(total).map_err(|_| ReaderError::SizeOverflow(entry.path().to_string()))
    }

    fn open_package<'a>(
        &self,
        open_files: &'a mut HashMap<u16, (File, u64)>,
        pkg_id: u16,
    ) -> Result<&'a mut (File, u64), ReaderError> {
        match open_files.entry(pkg_id) {
            Entry::Occupied(slot) => Ok(slot.into_mut()),
            Entry::Vacant(slot) => {
                let path = self.package_path(pkg_id);
                let file = File::open(&path).map_err(|err| {
                    if err.kind() == io::ErrorKind::NotFound {
                        ReaderError::MissingPackage { pkg_id, path }
                    } else {
                        ReaderError::Io(err)
                    }
                })?;
                let len = file.metadata()?.len();
                Ok(slot.insert((file, len)))
            }
        }
    }

    fn decode_chunk_into(
        &self,
        entry_path: &str,
        chunk: &SdfChunk,
        header: &SdfTocHeader,
        open_files: &mut HashMap<u16, (File, u64)>,
        out: &mut Vec<u8>,
        max_bytes: Option<usize>,
    ) -> Result<(), ReaderError> {
        if let Some(limit) = max_bytes {
            if out.len() >= limit {
                return Ok(());
            }
        }

        let pkg_id = chunk.pkg_id();
        let (file, file_len) = self.open_package(open_files, pkg_id)?;
        let file_len = *file_len;
        let mut file_pos = chunk.offset();
        if file_pos > file_len {
            return Err(ReaderError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunk offset exceeds .sdfdata file length",
            )));
        }
        file.seek(SeekFrom::Start(file_pos))?;

        let uncomp_total = usize::try_from(chunk.uncompressed_size())
            .map_err(|_| ReaderError::SizeOverflow(entry_path.to_string()))?;

        if !chunk.is_compressed() {
            check_file_span(file_pos, chunk.uncompressed_size(), file_len)?;
            let to_read = match max_bytes {
                Some(limit) => uncomp_total.min(limit.saturating_sub(out.len())),
                None => uncomp_total,
            };
            read_exact_append(file, out, to_read, entry_path)?;
            return Ok(());
        }

        let codec = if header.game_id() == 0 {
            CompressionCodec::Zlib
        } else {
            CompressionCodec::Oodle
        };
        let cipher = header.cipher();
        let start_out = out.len();

        match chunk.pages() {
            ChunkPages::Single => {
                let comp_len = usize::try_from(chunk.compressed_size())
                    .map_err(|_| ReaderError::SizeOverflow(entry_path.to_string()))?;
                if comp_len > self.max_entry_bytes {
                    return Err(ReaderError::MemoryBudgetExceeded {
                        entry: entry_path.to_string(),
                        required: chunk.compressed_size(),
                        limit: self.max_entry_bytes,
                    });
                }
                check_file_span(file_pos, chunk.compressed_size(), file_len)?;

                if let Some(limit) = max_bytes {
                    let want = limit.saturating_sub(out.len()).min(uncomp_total);
                    if codec == CompressionCodec::Zlib && !chunk.is_encrypted() {
                        let comp_buf = read_exact_alloc(file, comp_len, entry_path)?;
                        let mut decoder = ZlibDecoder::new(comp_buf.as_slice()).take(want as u64);
                        let mut tmp = try_with_capacity(want.min(CHUNK_PREALLOC_CAP), entry_path)?;
                        decoder.read_to_end(&mut tmp)?;
                        try_extend_from_slice(out, &tmp, entry_path)?;
                        return Ok(());
                    }
                }

                if chunk.uncompressed_size() > self.max_entry_bytes as u64 {
                    return Err(ReaderError::MemoryBudgetExceeded {
                        entry: entry_path.to_string(),
                        required: chunk.uncompressed_size(),
                        limit: self.max_entry_bytes,
                    });
                }
                decode_page_into(
                    file,
                    &self.decompressor,
                    codec,
                    cipher,
                    chunk.is_encrypted(),
                    comp_len,
                    uncomp_total,
                    entry_path,
                    self.max_entry_bytes,
                    out,
                )?;
                if let Some(limit) = max_bytes {
                    out.truncate(limit);
                }
            }
            ChunkPages::Paged(pages) => {
                validate_paged_chunk(entry_path, chunk, pages)?;
                check_file_span(file_pos, chunk.compressed_size(), file_len)?;
                let mut rem = chunk.uncompressed_size();
                for &pc in pages {
                    if let Some(limit) = max_bytes {
                        if out.len() >= limit {
                            out.truncate(limit);
                            return Ok(());
                        }
                    }
                    let pc_u64 = pc as u64;
                    let pu_u64 = if pc_u64 == chunk.compressed_size() {
                        rem
                    } else {
                        rem.min(PAGE_SIZE)
                    };
                    let pu = usize::try_from(pu_u64)
                        .map_err(|_| ReaderError::SizeOverflow(entry_path.to_string()))?;

                    if pc == 0 || pc_u64 == pu_u64 {
                        check_file_span(file_pos, pu_u64, file_len)?;
                        let to_read = match max_bytes {
                            Some(limit) => pu.min(limit.saturating_sub(out.len())),
                            None => pu,
                        };
                        read_exact_append(file, out, to_read, entry_path)?;
                        file_pos += pu_u64;
                    } else {
                        check_file_span(file_pos, pc_u64, file_len)?;
                        decode_page_into(
                            file,
                            &self.decompressor,
                            codec,
                            cipher,
                            chunk.is_encrypted(),
                            pc as usize,
                            pu,
                            entry_path,
                            self.max_entry_bytes,
                            out,
                        )?;
                        file_pos += pc_u64;
                    }
                    rem = rem.saturating_sub(pu_u64);
                }
                if let Some(limit) = max_bytes {
                    out.truncate(limit);
                }
            }
        }

        if max_bytes.is_none() {
            let written = out.len().saturating_sub(start_out);
            if written != uncomp_total {
                return Err(ReaderError::InvalidChunkLayout {
                    entry: entry_path.to_string(),
                    detail: format!(
                        "decoded chunk size {written} does not match declared uncompressed_size {uncomp_total}"
                    ),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn read_entry_bytes(
        &self,
        entry: &SdfEntry,
        header: &SdfTocHeader,
        dds_headers: &[Vec<u8>],
    ) -> Result<Vec<u8>, ReaderError> {
        let hdr_slice = self.resolve_header_slice(entry, dds_headers)?;
        let hdr_len = hdr_slice.map_or(0, <[u8]>::len);
        let total = self.check_entry_budget(entry, hdr_len)?;

        let mut out = try_with_capacity(total.min(CHUNK_PREALLOC_CAP), entry.path())?;
        if let Some(hdr) = hdr_slice {
            try_extend_from_slice(&mut out, hdr, entry.path())?;
        }

        let mut open_files: HashMap<u16, (File, u64)> = HashMap::new();
        for chunk in entry.chunks() {
            self.decode_chunk_into(entry.path(), chunk, header, &mut open_files, &mut out, None)?;
        }
        Ok(out)
    }

    pub(crate) fn read_entry_prefix(
        &self,
        entry: &SdfEntry,
        header: &SdfTocHeader,
        dds_headers: &[Vec<u8>],
        max_bytes: usize,
    ) -> Result<Vec<u8>, ReaderError> {
        let hdr_slice = self.resolve_header_slice(entry, dds_headers)?;
        let mut out = try_with_capacity(max_bytes.min(CHUNK_PREALLOC_CAP), entry.path())?;
        if let Some(hdr) = hdr_slice {
            let take = hdr.len().min(max_bytes);
            try_extend_from_slice(&mut out, &hdr[..take], entry.path())?;
        }
        if out.len() >= max_bytes {
            return Ok(out);
        }

        let mut open_files: HashMap<u16, (File, u64)> = HashMap::new();
        for chunk in entry.chunks() {
            if out.len() >= max_bytes {
                break;
            }
            self.decode_chunk_into(
                entry.path(),
                chunk,
                header,
                &mut open_files,
                &mut out,
                Some(max_bytes),
            )?;
        }
        out.truncate(max_bytes);
        Ok(out)
    }

    pub(crate) fn read_entry_payload(
        &self,
        entry: &SdfEntry,
        header: &SdfTocHeader,
        dds_headers: &[Vec<u8>],
    ) -> Result<AssetPayload, ReaderError> {
        let hdr_slice = self.resolve_header_slice(entry, dds_headers)?;
        let hdr_len = hdr_slice.map_or(0, <[u8]>::len);
        self.check_entry_budget(entry, hdr_len)?;

        let hdr_bytes = match hdr_slice {
            Some(slice) => {
                let mut v = try_with_capacity(slice.len(), entry.path())?;
                v.extend_from_slice(slice);
                Some(v)
            }
            None => None,
        };

        let mut open_files: HashMap<u16, (File, u64)> = HashMap::new();
        let mut decoded_chunks = Vec::with_capacity(entry.chunks().len());
        for chunk in entry.chunks() {
            let uncomp_total = usize::try_from(chunk.uncompressed_size())
                .map_err(|_| ReaderError::SizeOverflow(entry.path().to_string()))?;
            let mut buf = try_with_capacity(uncomp_total.min(CHUNK_PREALLOC_CAP), entry.path())?;
            self.decode_chunk_into(entry.path(), chunk, header, &mut open_files, &mut buf, None)?;
            decoded_chunks.push(buf);
        }

        Ok(AssetPayload {
            entry_id: entry.id(),
            path: entry.path().to_string(),
            kind: entry.kind(),
            header: hdr_bytes,
            chunks: decoded_chunks,
        })
    }
}

fn validate_paged_chunk(
    entry_path: &str,
    chunk: &SdfChunk,
    pages: &[u16],
) -> Result<(), ReaderError> {
    let mut rem = chunk.uncompressed_size();
    let mut consumed_comp = 0u64;
    let declared_comp = chunk.compressed_size();

    for &pc in pages {
        if rem == 0 {
            return Err(ReaderError::InvalidChunkLayout {
                entry: entry_path.to_string(),
                detail: "extra pages beyond uncompressed size".to_string(),
            });
        }
        let pc_u64 = pc as u64;
        let pu_u64 = if pc_u64 == declared_comp {
            rem
        } else {
            rem.min(PAGE_SIZE)
        };
        let disk_len = if pc == 0 || pc_u64 == pu_u64 {
            pu_u64
        } else {
            pc_u64
        };
        consumed_comp = consumed_comp
            .checked_add(disk_len)
            .ok_or_else(|| ReaderError::SizeOverflow(entry_path.to_string()))?;
        if consumed_comp > declared_comp {
            return Err(ReaderError::InvalidChunkLayout {
                entry: entry_path.to_string(),
                detail: format!(
                    "paged chunk consumes {consumed_comp} bytes, exceeding declared compressed_size {declared_comp}"
                ),
            });
        }
        rem -= pu_u64;
    }

    if rem != 0 {
        return Err(ReaderError::InvalidChunkLayout {
            entry: entry_path.to_string(),
            detail: format!("page table leaves {rem} uncompressed bytes uncovered"),
        });
    }
    if consumed_comp != declared_comp {
        return Err(ReaderError::InvalidChunkLayout {
            entry: entry_path.to_string(),
            detail: format!(
                "page table consumes {consumed_comp} bytes, expected compressed_size {declared_comp}"
            ),
        });
    }
    Ok(())
}

fn try_with_capacity(cap: usize, entry: &str) -> Result<Vec<u8>, ReaderError> {
    let mut out = Vec::new();
    out.try_reserve_exact(cap).map_err(|_| ReaderError::AllocationFailed {
        entry: entry.to_string(),
        bytes: cap,
    })?;
    Ok(out)
}

fn try_alloc_zeroed(len: usize, entry: &str) -> Result<Vec<u8>, ReaderError> {
    let mut out = try_with_capacity(len, entry)?;
    out.resize(len, 0);
    Ok(out)
}

fn try_extend_from_slice(dst: &mut Vec<u8>, src: &[u8], entry: &str) -> Result<(), ReaderError> {
    dst.try_reserve(src.len())
        .map_err(|_| ReaderError::AllocationFailed {
            entry: entry.to_string(),
            bytes: src.len(),
        })?;
    dst.extend_from_slice(src);
    Ok(())
}

fn read_exact_alloc(file: &mut File, len: usize, entry: &str) -> Result<Vec<u8>, ReaderError> {
    let mut buf = try_alloc_zeroed(len, entry)?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_exact_append(
    file: &mut File,
    out: &mut Vec<u8>,
    len: usize,
    entry: &str,
) -> Result<(), ReaderError> {
    let start = out.len();
    let new_len = start
        .checked_add(len)
        .ok_or_else(|| ReaderError::SizeOverflow(entry.to_string()))?;
    out.try_reserve_exact(len)
        .map_err(|_| ReaderError::AllocationFailed {
            entry: entry.to_string(),
            bytes: len,
        })?;
    out.resize(new_len, 0);
    file.read_exact(&mut out[start..new_len])?;
    Ok(())
}

fn check_file_span(pos: u64, len: u64, file_len: u64) -> Result<(), ReaderError> {
    let end = pos.checked_add(len).ok_or_else(|| {
        ReaderError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "chunk span overflows file offset",
        ))
    })?;
    if end > file_len {
        return Err(ReaderError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "chunk extends past end of .sdfdata",
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decode_page_into(
    file: &mut File,
    decompressor: &Decompressor,
    codec: CompressionCodec,
    cipher: crate::decompress::SnowdropCipher,
    is_encrypted: bool,
    comp_len: usize,
    uncomp_len: usize,
    entry_path: &str,
    max_entry_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), ReaderError> {
    if comp_len > max_entry_bytes {
        return Err(ReaderError::MemoryBudgetExceeded {
            entry: entry_path.to_string(),
            required: comp_len as u64,
            limit: max_entry_bytes,
        });
    }
    let mut comp_buf = read_exact_alloc(file, comp_len, entry_path)?;
    if is_encrypted {
        decompressor.decrypt(cipher, &mut comp_buf)?;
    }
    let decoded = decompressor.decompress(codec, &comp_buf, Some(uncomp_len))?;
    try_extend_from_slice(out, &decoded, entry_path)?;
    Ok(())
}

fn detect_c_layer_tags(data_dir: &Path) -> Vec<String> {
    let entries = match fs::read_dir(data_dir) {
        Ok(it) => it,
        Err(_) => return Vec::new(),
    };
    let mut found: BTreeMap<usize, String> = BTreeMap::new();
    for item in entries.flatten() {
        let path = item.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("sdf-C-") || !name.ends_with(".sdfdata") {
            continue;
        }
        let stem = &name[..name.len() - ".sdfdata".len()];
        let mut parts = stem.splitn(4, '-');
        let (_sdf, _c, Some(num_s), Some(tag)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(num) = num_s.parse::<usize>() {
            let sub_idx = (num % 1000) / 100;
            found.insert(sub_idx, tag.to_string());
        }
    }
    let Some(&max_idx) = found.keys().next_back() else {
        return Vec::new();
    };
    (0..=max_idx)
        .map(|i| {
            found.get(&i).cloned().unwrap_or_else(|| {
                DEFAULT_C_LAYER_TAGS
                    .get(i)
                    .copied()
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("l{i}"))
            })
        })
        .collect()
}
