//! `.sdfdata` package discovery, chunked/paged extraction and payload assembly.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::decompress::{CompressionCodec, DecompressError, Decompressor, KeyRing};

use super::toc::{AssetKind, ChunkPages, SdfEntry, SdfTocHeader};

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
    pub fn into_bytes(self) -> Vec<u8> {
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
}

impl PackageReader {
    pub(crate) fn new(
        data_dir: PathBuf,
        header_locales: &[String],
        oodle_path: Option<PathBuf>,
        keyfile_path: Option<PathBuf>,
        preloaded_keys: Option<KeyRing>,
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

    pub(crate) fn read_entry_payload(
        &self,
        entry: &SdfEntry,
        header: &SdfTocHeader,
        dds_headers: &[Vec<u8>],
    ) -> Result<AssetPayload, ReaderError> {
        let hdr_bytes = match entry.header_index() {
            Some(idx) => {
                let slice = dds_headers
                    .get(idx as usize)
                    .ok_or(ReaderError::MissingEmbeddedHeader(idx))?;
                Some(slice.clone())
            }
            None => None,
        };

        let cipher = header.cipher();
        let game_id = header.game_id();
        let mut open_files: HashMap<u16, (File, u64)> = HashMap::new();
        let mut decoded_chunks = Vec::with_capacity(entry.chunks().len());

        for chunk in entry.chunks() {
            let pkg_id = chunk.pkg_id();
            let (file, file_len) = match open_files.entry(pkg_id) {
                Entry::Occupied(slot) => slot.into_mut(),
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
                    slot.insert((file, len))
                }
            };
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
                .map_err(|_| ReaderError::SizeOverflow(entry.path().to_string()))?;

            if !chunk.is_compressed() {
                check_file_span(file_pos, chunk.uncompressed_size(), file_len)?;
                let mut raw = vec![0u8; uncomp_total];
                file.read_exact(&mut raw)?;
                decoded_chunks.push(raw);
                continue;
            }

            let mut out = Vec::with_capacity(uncomp_total.min(CHUNK_PREALLOC_CAP));
            let mut rem = chunk.uncompressed_size();
            let codec = if game_id == 0 {
                CompressionCodec::Zlib
            } else {
                CompressionCodec::Oodle
            };

            match chunk.pages() {
                ChunkPages::Single => {
                    let comp_len = usize::try_from(chunk.compressed_size())
                        .map_err(|_| ReaderError::SizeOverflow(entry.path().to_string()))?;
                    check_file_span(file_pos, chunk.compressed_size(), file_len)?;
                    decode_page_into(
                        file,
                        &self.decompressor,
                        codec,
                        cipher,
                        chunk.is_encrypted(),
                        comp_len,
                        uncomp_total,
                        &mut out,
                    )?;
                }
                ChunkPages::Paged(pages) => {
                    for &pc in pages {
                        let pc_u64 = pc as u64;
                        let pu_u64 = if pc_u64 == chunk.compressed_size() {
                            rem
                        } else {
                            rem.min(PAGE_SIZE)
                        };
                        let pu = usize::try_from(pu_u64)
                            .map_err(|_| ReaderError::SizeOverflow(entry.path().to_string()))?;

                        if pc == 0 || pc_u64 == pu_u64 {
                            check_file_span(file_pos, pu_u64, file_len)?;
                            let start = out.len();
                            let new_len = start
                                .checked_add(pu)
                                .ok_or_else(|| ReaderError::SizeOverflow(entry.path().to_string()))?;
                            out.resize(new_len, 0);
                            file.read_exact(&mut out[start..new_len])?;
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
                                &mut out,
                            )?;
                            file_pos += pc_u64;
                        }
                        rem = rem.saturating_sub(pu_u64);
                    }
                }
            }

            decoded_chunks.push(out);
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
    out: &mut Vec<u8>,
) -> Result<(), ReaderError> {
    let mut comp_buf = vec![0u8; comp_len];
    file.read_exact(&mut comp_buf)?;
    if is_encrypted {
        decompressor.decrypt(cipher, &mut comp_buf)?;
    }
    let decoded = decompressor.decompress(codec, &comp_buf, Some(uncomp_len))?;
    out.extend_from_slice(&decoded);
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
