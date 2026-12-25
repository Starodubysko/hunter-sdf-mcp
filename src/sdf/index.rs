//! Search query engine, hash-accelerated path lookup and binary disk cache
//! for Snowdrop `.sdftoc` entry indices.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use regex::RegexBuilder;
use thiserror::Error;

use super::toc::{AssetKind, ChunkPages, SdfChunk, SdfEntry, SdfTocHeader};

const CACHE_MAGIC: &[u8; 4] = b"HMCI";
const CACHE_VERSION: u32 = 1;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors raised while running search queries against an SDF index.
#[derive(Debug, Error)]
pub enum IndexError {
    #[error("invalid search regex pattern: {0}")]
    InvalidRegex(#[from] regex::Error),
}

/// Filter and pagination options for searching `.sdftoc` entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchQuery {
    substring: Option<String>,
    glob: Option<String>,
    regex: Option<String>,
    extension: Option<String>,
    kind: Option<AssetKind>,
    offset: usize,
    limit: Option<usize>,
}

impl SearchQuery {
    /// Creates an empty query matching all archive entries.
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters paths by a case-insensitive substring (`\` treated as `/`).
    pub fn with_substring(mut self, substring: impl Into<String>) -> Self {
        let s = substring.into();
        self.substring = if s.is_empty() { None } else { Some(s) };
        self
    }

    /// Filters paths by a case-insensitive glob (`*` and `?`, `\` treated as `/`).
    pub fn with_glob(mut self, glob: impl Into<String>) -> Self {
        let g = glob.into();
        self.glob = if g.is_empty() { None } else { Some(g) };
        self
    }

    /// Filters paths by a case-insensitive regular expression.
    pub fn with_regex(mut self, pattern: impl Into<String>) -> Self {
        let r = pattern.into();
        self.regex = if r.is_empty() { None } else { Some(r) };
        self
    }

    /// Filters entries by file extension (with or without leading `.`).
    pub fn with_extension(mut self, ext: impl Into<String>) -> Self {
        let cleaned = ext.into().trim_start_matches('.').to_string();
        self.extension = if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        };
        self
    }

    /// Filters entries by classified `AssetKind`.
    pub fn with_kind(mut self, kind: AssetKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Sets the number of matching entries to skip before collecting results.
    pub fn with_offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }

    /// Caps the maximum number of returned entries.
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    pub fn substring(&self) -> Option<&str> {
        self.substring.as_deref()
    }

    pub fn glob(&self) -> Option<&str> {
        self.glob.as_deref()
    }

    pub fn regex(&self) -> Option<&str> {
        self.regex.as_deref()
    }

    pub fn extension(&self) -> Option<&str> {
        self.extension.as_deref()
    }

    pub fn kind(&self) -> Option<AssetKind> {
        self.kind
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn limit(&self) -> Option<usize> {
        self.limit
    }
}

/// Paginated search output returned by `SdfArchive::search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    total_matches: usize,
    entries: Vec<SdfEntry>,
}

impl SearchResult {
    pub fn total_matches(&self) -> usize {
        self.total_matches
    }

    pub fn entries(&self) -> &[SdfEntry] {
        &self.entries
    }

    pub fn into_entries(self) -> Vec<SdfEntry> {
        self.entries
    }
}

pub(crate) struct SdfIndex {
    entries: Vec<SdfEntry>,
    by_hash: Vec<(u64, u32)>,
}

impl SdfIndex {
    pub(crate) fn build(entries: Vec<SdfEntry>) -> Self {
        let mut by_hash = Vec::with_capacity(entries.len());
        for entry in &entries {
            by_hash.push((hash_normalized_path(entry.path()), entry.id()));
        }
        by_hash.sort_unstable_by_key(|&(h, id)| (h, id));
        Self { entries, by_hash }
    }

    pub(crate) fn entries(&self) -> &[SdfEntry] {
        &self.entries
    }

    pub(crate) fn get_by_id(&self, id: u32) -> Option<&SdfEntry> {
        self.entries.get(id as usize)
    }

    pub(crate) fn get_by_path(&self, path: &str) -> Option<&SdfEntry> {
        let target_hash = hash_normalized_path(path);
        let pos = self
            .by_hash
            .binary_search_by_key(&target_hash, |&(h, _)| h)
            .ok()?;

        let mut left = pos;
        while left > 0 && self.by_hash[left - 1].0 == target_hash {
            left -= 1;
        }
        for &(h, id) in &self.by_hash[left..] {
            if h != target_hash {
                break;
            }
            if let Some(entry) = self.entries.get(id as usize) {
                if paths_equal_normalized(entry.path(), path) {
                    return Some(entry);
                }
            }
        }
        None
    }

    pub(crate) fn search(&self, query: &SearchQuery) -> Result<SearchResult, IndexError> {
        let compiled_regex = match query.regex() {
            Some(pat) => Some(
                RegexBuilder::new(pat)
                    .case_insensitive(true)
                    .build()?,
            ),
            None => None,
        };
        let norm_sub = query.substring().map(normalize_query_slashes);
        let norm_glob = query.glob().map(normalize_query_slashes);

        let mut total_matches = 0usize;
        let mut collected = Vec::new();
        let limit = query.limit().unwrap_or(usize::MAX);

        for entry in &self.entries {
            if let Some(kind) = query.kind() {
                if entry.kind() != kind {
                    continue;
                }
            }
            if let Some(ext) = query.extension() {
                if !entry
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(ext))
                {
                    continue;
                }
            }
            if let Some(sub) = norm_sub.as_deref() {
                if !contains_ascii_ci(entry.path(), sub) {
                    continue;
                }
            }
            if let Some(pat) = norm_glob.as_deref() {
                if !glob_matches_ci(entry.path(), pat) {
                    continue;
                }
            }
            if let Some(rx) = compiled_regex.as_ref() {
                if !rx.is_match(entry.path()) {
                    continue;
                }
            }

            if total_matches >= query.offset() && collected.len() < limit {
                collected.push(entry.clone());
            }
            total_matches += 1;
        }

        Ok(SearchResult {
            total_matches,
            entries: collected,
        })
    }
}

pub(crate) struct CachedArchiveData {
    pub header: SdfTocHeader,
    pub dds_headers: Vec<Vec<u8>>,
    pub index: SdfIndex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    canonical_path: String,
}

impl FileStamp {
    fn from_path(toc_path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(toc_path)?;
        let modified = meta.modified()?;
        let dur = modified
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let canonical = fs::canonicalize(toc_path).unwrap_or_else(|_| toc_path.to_path_buf());
        Ok(Self {
            size: meta.len(),
            mtime_secs: dur.as_secs(),
            mtime_nanos: dur.subsec_nanos(),
            canonical_path: canonical.to_string_lossy().into_owned(),
        })
    }
}

pub(crate) fn default_cache_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("HUNTER_CACHE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::temp_dir().join("hunter-mcp-cache")
}

pub(crate) fn load_cached_index(toc_path: &Path, cache_dir: &Path) -> Option<CachedArchiveData> {
    let stamp = FileStamp::from_path(toc_path).ok()?;
    let cache_file = cache_file_path(cache_dir, &stamp.canonical_path);
    let raw = fs::read(&cache_file).ok()?;
    decode_cache(&raw, &stamp)
}

pub(crate) fn save_cached_index(
    toc_path: &Path,
    cache_dir: &Path,
    header: &SdfTocHeader,
    dds_headers: &[Vec<u8>],
    index: &SdfIndex,
) -> io::Result<()> {
    let stamp = FileStamp::from_path(toc_path)?;
    fs::create_dir_all(cache_dir)?;
    let target = cache_file_path(cache_dir, &stamp.canonical_path);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = cache_dir.join(format!(
        "{}.tmp.{}.{seq}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("toc.hmci"),
        std::process::id()
    ));

    let write_res = (|| -> io::Result<()> {
        let file = File::create(&tmp)?;
        let mut w = BufWriter::with_capacity(1 << 20, file);
        encode_cache(&mut w, &stamp, header, dds_headers, index)?;
        w.flush()?;
        let inner = w.into_inner().map_err(|e| e.into_error())?;
        inner.sync_all()?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return write_res;
    }

    if let Err(err) = atomic_replace_file(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Atomically replaces `dst` with `src` without removing `dst` first.
pub(crate) fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                existing_file_name: *const u16,
                new_file_name: *const u16,
                flags: u32,
            ) -> i32;
        }
        let mut src_wide: Vec<u16> = src.as_os_str().encode_wide().collect();
        let mut dst_wide: Vec<u16> = dst.as_os_str().encode_wide().collect();
        if src_wide.contains(&0) || dst_wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            ));
        }
        src_wide.push(0);
        dst_wide.push(0);
        // SAFETY: Both slices are valid NUL-terminated UTF-16 paths.
        let ok = unsafe {
            MoveFileExW(
                src_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

fn cache_file_path(cache_dir: &Path, canonical_path: &str) -> PathBuf {
    let h = hash_normalized_path(canonical_path);
    cache_dir.join(format!("toc_{h:016x}.hmci"))
}

fn encode_cache<W: Write>(
    w: &mut W,
    stamp: &FileStamp,
    header: &SdfTocHeader,
    dds_headers: &[Vec<u8>],
    index: &SdfIndex,
) -> io::Result<()> {
    w.write_all(CACHE_MAGIC)?;
    write_u32(w, CACHE_VERSION)?;
    write_u64(w, stamp.size)?;
    write_u64(w, stamp.mtime_secs)?;
    write_u32(w, stamp.mtime_nanos)?;
    write_bytes_u32(w, stamp.canonical_path.as_bytes())?;

    write_u32(w, header.version())?;
    w.write_all(&[header.game_id()])?;
    write_u32(w, header.toc_uncompressed_size())?;
    write_u32(w, header.toc_compressed_size())?;
    write_u32(w, header.unk10())?;
    write_u32(w, header.dds_table_count())?;
    write_u32(w, header.embedded_header_count())?;
    write_u32(w, header.unk1c())?;
    write_u16(w, header.variant_u16())?;
    w.write_all(&[
        header.flag1(),
        header.flag2(),
        u8::from(header.has_pkg_flag()),
    ])?;
    write_len_u32(w, header.locales().len())?;
    for loc in header.locales() {
        write_bytes_u32(w, loc.as_bytes())?;
    }
    write_bytes_u32(w, header.tag_block())?;
    write_bytes_u32(w, header.footer())?;

    write_len_u32(w, dds_headers.len())?;
    for hdr in dds_headers {
        write_bytes_u32(w, hdr)?;
    }

    write_len_u32(w, index.entries.len())?;
    for entry in &index.entries {
        write_u32(w, entry.id())?;
        write_bytes_u32(w, entry.path().as_bytes())?;
        match entry.header_index() {
            Some(idx) => {
                w.write_all(&[1])?;
                write_u32(w, idx)?;
            }
            None => w.write_all(&[0])?,
        }
        write_len_u32(w, entry.chunks().len())?;
        for chunk in entry.chunks() {
            write_u16(w, chunk.pkg_id())?;
            write_u64(w, chunk.offset())?;
            write_u64(w, chunk.compressed_size())?;
            write_u64(w, chunk.uncompressed_size())?;
            w.write_all(&[u8::from(chunk.is_encrypted()), chunk.flags()])?;
            write_u32(w, chunk.trailing_hash())?;
            match chunk.pages() {
                ChunkPages::Single => write_u32(w, 0)?,
                ChunkPages::Paged(pages) => {
                    write_len_u32(w, pages.len())?;
                    for &p in pages {
                        write_u16(w, p)?;
                    }
                }
            }
        }
    }

    write_len_u32(w, index.by_hash.len())?;
    for &(hash, id) in &index.by_hash {
        write_u64(w, hash)?;
        write_u32(w, id)?;
    }

    Ok(())
}

struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn checked_count(&mut self, min_item_bytes: usize) -> Option<usize> {
        let count = self.u32()? as usize;
        if min_item_bytes > 0 && count > self.remaining() / min_item_bytes {
            return None;
        }
        Some(count)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let s = self.take(4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let s = self.take(8)?;
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn bytes_u32(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn string_u32(&mut self) -> Option<String> {
        let bytes = self.bytes_u32()?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }
}

fn decode_cache(raw: &[u8], expected_stamp: &FileStamp) -> Option<CachedArchiveData> {
    let mut r = SliceReader::new(raw);
    if r.take(4)? != CACHE_MAGIC || r.u32()? != CACHE_VERSION {
        return None;
    }

    let size = r.u64()?;
    let mtime_secs = r.u64()?;
    let mtime_nanos = r.u32()?;
    let canonical_path = r.string_u32()?;
    if size != expected_stamp.size
        || mtime_secs != expected_stamp.mtime_secs
        || mtime_nanos != expected_stamp.mtime_nanos
        || canonical_path != expected_stamp.canonical_path
    {
        return None;
    }

    let version = r.u32()?;
    let game_id = r.u8()?;
    let toc_uncomp = r.u32()?;
    let toc_comp = r.u32()?;
    let unk10 = r.u32()?;
    let dds_count = r.u32()?;
    let pkg_count = r.u32()?;
    let unk1c = r.u32()?;
    let variant_u16 = r.u16()?;
    let flag1 = r.u8()?;
    let flag2 = r.u8()?;
    let has_pkg_flag = match r.u8()? {
        0 => false,
        1 => true,
        _ => return None,
    };

    let locale_cnt = r.checked_count(4)?;
    let mut locales = Vec::with_capacity(locale_cnt);
    for _ in 0..locale_cnt {
        locales.push(r.string_u32()?);
    }
    let tag_block = r.bytes_u32()?.to_vec();
    let footer = r.bytes_u32()?.to_vec();
    let header = SdfTocHeader::from_parts(
        version,
        game_id,
        toc_uncomp,
        toc_comp,
        unk10,
        dds_count,
        pkg_count,
        unk1c,
        variant_u16,
        flag1,
        flag2,
        has_pkg_flag,
        locales,
        tag_block,
        footer,
    );

    let dds_hdr_cnt = r.checked_count(4)?;
    let mut dds_headers = Vec::with_capacity(dds_hdr_cnt);
    for _ in 0..dds_hdr_cnt {
        dds_headers.push(r.bytes_u32()?.to_vec());
    }

    let entry_cnt = r.checked_count(13)?;
    let mut entries = Vec::with_capacity(entry_cnt);
    for expected_idx in 0..entry_cnt {
        let id = r.u32()?;
        if id as usize != expected_idx {
            return None;
        }
        let path = r.string_u32()?;
        let has_hdr = match r.u8()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let header_index = if has_hdr { Some(r.u32()?) } else { None };
        let chunk_cnt = r.checked_count(36)?;
        let mut chunks = Vec::with_capacity(chunk_cnt);
        for _ in 0..chunk_cnt {
            let pkg_id = r.u16()?;
            let offset = r.u64()?;
            let comp_size = r.u64()?;
            let uncomp_size = r.u64()?;
            let is_encrypted = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let flags = r.u8()?;
            let trailing_hash = r.u32()?;
            let page_cnt = r.checked_count(2)?;
            let pages = if page_cnt == 0 {
                ChunkPages::Single
            } else {
                let mut list = Vec::with_capacity(page_cnt);
                for _ in 0..page_cnt {
                    list.push(r.u16()?);
                }
                ChunkPages::Paged(list)
            };
            chunks.push(SdfChunk::new(
                pkg_id,
                offset,
                comp_size,
                uncomp_size,
                pages,
                is_encrypted,
                flags,
                trailing_hash,
            ));
        }
        entries.push(SdfEntry::new(id, path, header_index, chunks));
    }

    let hash_cnt = r.checked_count(12)?;
    if hash_cnt != entries.len() {
        return None;
    }
    let mut by_hash = Vec::with_capacity(hash_cnt);
    let mut seen = vec![false; entries.len()];
    let mut prev: Option<(u64, u32)> = None;
    for _ in 0..hash_cnt {
        let hash = r.u64()?;
        let id = r.u32()?;
        if prev.is_some_and(|p| p >= (hash, id)) {
            return None;
        }
        let idx = id as usize;
        let entry = entries.get(idx)?;
        if seen[idx] {
            return None;
        }
        if hash != hash_normalized_path(entry.path()) {
            return None;
        }
        seen[idx] = true;
        prev = Some((hash, id));
        by_hash.push((hash, id));
    }

    if r.pos != raw.len() {
        return None;
    }

    Some(CachedArchiveData {
        header,
        dds_headers,
        index: SdfIndex { entries, by_hash },
    })
}

fn write_u16<W: Write>(w: &mut W, v: u16) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u32<W: Write>(w: &mut W, v: u32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u64<W: Write>(w: &mut W, v: u64) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_len_u32<W: Write>(w: &mut W, len: usize) -> io::Result<()> {
    let v = u32::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cache length exceeds u32"))?;
    write_u32(w, v)
}

fn write_bytes_u32<W: Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    write_len_u32(w, bytes.len())?;
    w.write_all(bytes)
}

fn normalize_query_slashes(s: &str) -> String {
    if s.contains('\\') {
        s.replace('\\', "/")
    } else {
        s.to_string()
    }
}

fn hash_normalized_path(path: &str) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let trimmed = path.trim_start_matches(['/', '\\']);
    let mut hash = FNV_OFFSET;
    for &b in trimmed.as_bytes() {
        let norm = if b == b'\\' {
            b'/'
        } else {
            b.to_ascii_lowercase()
        };
        hash ^= norm as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn paths_equal_normalized(stored: &str, query: &str) -> bool {
    let a = stored.trim_start_matches(['/', '\\']).as_bytes();
    let b = query.trim_start_matches(['/', '\\']).as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(&x, &y)| {
        let nx = if x == b'\\' { b'/' } else { x.to_ascii_lowercase() };
        let ny = if y == b'\\' { b'/' } else { y.to_ascii_lowercase() };
        nx == ny
    })
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        let first_lo = n[0].to_ascii_lowercase();
        let first_hi = n[0].to_ascii_uppercase();
        let rest = &n[1..];
        let limit = h.len() - n.len();
        for i in 0..=limit {
            let b = h[i];
            if (b == first_lo || b == first_hi)
                && h[i + 1..i + n.len()].eq_ignore_ascii_case(rest)
            {
                return true;
            }
        }
        return false;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

fn glob_matches_ci(text: &str, pattern: &str) -> bool {
    let t = text.as_bytes();
    let p = pattern.as_bytes();
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            while pi < p.len() && p[pi] == b'*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if pi < p.len()
            && (p[pi] == b'?' || t[ti].eq_ignore_ascii_case(&p[pi]))
        {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
