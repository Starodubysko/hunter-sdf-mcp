//! Snowdrop `.sdftoc` (`WEST`) container parser, binary trie traversal and
//! chunk descriptor model.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::decompress::{
    decompress_zlib, decrypt_snowdrop_payload, CompressionCodec, DecompressError, KeyRing,
    SnowdropCipher,
};

const WEST_MAGIC: &[u8; 4] = b"WEST";
const TAG_BLOCK_LEN: usize = 0x30;
const FLAG1_BLOCK_LEN: usize = 0x140;
const LOCALE_BLOCK_LEN: usize = 0x3C;
const LOCALE_SLOT_LEN: usize = 6;
const DDS_HEADER_RECORD_LEN: usize = 0x98;
const DDS_HEADER_MAX_DATA: usize = 0x94;

/// Errors returned while parsing `.sdftoc` headers or traversing TOC trie nodes.
#[derive(Debug, Error)]
pub enum TocError {
    #[error("invalid .sdftoc magic (expected WEST)")]
    InvalidMagic,
    #[error("unsupported .sdftoc version {0}")]
    UnsupportedVersion(u32),
    #[error("unexpected EOF in .sdftoc while parsing {0}")]
    Truncated(&'static str),
    #[error("unexpected EOF tag 0x00 in TOC trie at offset {0}")]
    UnexpectedZeroTag(usize),
    #[error("failed to decrypt TOC payload: {0}")]
    Decrypt(DecompressError),
    #[error("failed to inflate TOC payload: {0}")]
    Inflate(#[from] DecompressError),
}

/// High-level Snowdrop asset category inferred from virtual file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Texture,
    Model,
    Material,
    Skeleton,
    Animation,
    Shader,
    Audio,
    Localization,
    BinaryData,
    Other,
}

impl AssetKind {
    /// Classifies a virtual path from its lowercase extension.
    pub fn from_path(path: &str) -> Self {
        let ext = path
            .rsplit_once('.')
            .map(|(_, ext)| ext)
            .unwrap_or("");
        Self::from_extension(ext)
    }

    /// Classifies an asset from a file extension (with or without leading dot).
    pub fn from_extension(ext: &str) -> Self {
        let trimmed = ext.trim_start_matches('.');
        if trimmed.eq_ignore_ascii_case("dds") || trimmed.eq_ignore_ascii_case("stf") {
            Self::Texture
        } else if trimmed.eq_ignore_ascii_case("mmb") || trimmed.eq_ignore_ascii_case("mmodel") {
            Self::Model
        } else if trimmed.eq_ignore_ascii_case("mmaterial")
            || trimmed.eq_ignore_ascii_case("mshadergraph")
        {
            Self::Material
        } else if trimmed.eq_ignore_ascii_case("mskel")
            || trimmed.eq_ignore_ascii_case("mskeleton")
            || trimmed.eq_ignore_ascii_case("rig")
        {
            Self::Skeleton
        } else if trimmed.eq_ignore_ascii_case("manimsysbin")
            || trimmed.eq_ignore_ascii_case("mbakedaniminfo")
            || trimmed.eq_ignore_ascii_case("bpanimations")
            || trimmed.eq_ignore_ascii_case("manim")
            || trimmed.eq_ignore_ascii_case("manimclip")
        {
            Self::Animation
        } else if trimmed.eq_ignore_ascii_case("mshader")
            || trimmed.eq_ignore_ascii_case("cso")
            || trimmed.eq_ignore_ascii_case("dxbc")
            || trimmed.eq_ignore_ascii_case("dxil")
        {
            Self::Shader
        } else if trimmed.eq_ignore_ascii_case("wem")
            || trimmed.eq_ignore_ascii_case("bnk")
            || trimmed.eq_ignore_ascii_case("pck")
        {
            Self::Audio
        } else if trimmed.eq_ignore_ascii_case("loc")
            || trimmed.eq_ignore_ascii_case("lang")
        {
            Self::Localization
        } else if trimmed.eq_ignore_ascii_case("juice")
            || trimmed.eq_ignore_ascii_case("mgraphobject")
            || trimmed.eq_ignore_ascii_case("mphys")
            || trimmed.eq_ignore_ascii_case("mbvh")
            || trimmed.eq_ignore_ascii_case("mdata")
            || trimmed.eq_ignore_ascii_case("mworld")
        {
            Self::BinaryData
        } else {
            Self::Other
        }
    }

    /// Returns a stable lowercase identifier for serialization and display.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Texture => "texture",
            Self::Model => "model",
            Self::Material => "material",
            Self::Skeleton => "skeleton",
            Self::Animation => "animation",
            Self::Shader => "shader",
            Self::Audio => "audio",
            Self::Localization => "localization",
            Self::BinaryData => "binary_data",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for AssetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AssetKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "texture" | "tex" | "dds" => Ok(Self::Texture),
            "model" | "mesh" | "mmb" => Ok(Self::Model),
            "material" | "mat" | "mmaterial" => Ok(Self::Material),
            "skeleton" | "skel" | "rig" => Ok(Self::Skeleton),
            "animation" | "anim" => Ok(Self::Animation),
            "shader" => Ok(Self::Shader),
            "audio" => Ok(Self::Audio),
            "localization" | "loc" => Ok(Self::Localization),
            "binary_data" | "binary" | "data" => Ok(Self::BinaryData),
            "other" => Ok(Self::Other),
            other => Err(format!("unknown asset kind: {other}")),
        }
    }
}

/// Parsed `.sdftoc` (`WEST`) header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdfTocHeader {
    version: u32,
    game_id: u8,
    toc_uncomp_size: u32,
    toc_comp_size: u32,
    unk10: u32,
    dds_count: u32,
    pkg_count: u32,
    unk1c: u32,
    variant_u16: u16,
    flag1: u8,
    flag2: u8,
    has_pkg_flag: bool,
    locales: Vec<String>,
    tag_block: Vec<u8>,
    footer: Vec<u8>,
}

impl SdfTocHeader {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        version: u32,
        game_id: u8,
        toc_uncomp_size: u32,
        toc_comp_size: u32,
        unk10: u32,
        dds_count: u32,
        pkg_count: u32,
        unk1c: u32,
        variant_u16: u16,
        flag1: u8,
        flag2: u8,
        has_pkg_flag: bool,
        locales: Vec<String>,
        tag_block: Vec<u8>,
        footer: Vec<u8>,
    ) -> Self {
        Self {
            version,
            game_id,
            toc_uncomp_size,
            toc_comp_size,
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
        }
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn game_id(&self) -> u8 {
        self.game_id
    }

    pub fn cipher(&self) -> SnowdropCipher {
        SnowdropCipher::from_game_id(self.game_id).unwrap_or(SnowdropCipher::None)
    }

    pub fn toc_uncompressed_size(&self) -> u32 {
        self.toc_uncomp_size
    }

    pub fn toc_compressed_size(&self) -> u32 {
        self.toc_comp_size
    }

    pub fn dds_table_count(&self) -> u32 {
        self.dds_count
    }

    pub fn embedded_header_count(&self) -> u32 {
        self.pkg_count
    }

    pub fn unk10(&self) -> u32 {
        self.unk10
    }

    pub fn unk1c(&self) -> u32 {
        self.unk1c
    }

    pub fn variant_u16(&self) -> u16 {
        self.variant_u16
    }

    pub fn flag1(&self) -> u8 {
        self.flag1
    }

    pub fn flag2(&self) -> u8 {
        self.flag2
    }

    pub fn has_pkg_flag(&self) -> bool {
        self.has_pkg_flag
    }

    pub fn locales(&self) -> &[String] {
        &self.locales
    }

    pub fn tag_block(&self) -> &[u8] {
        &self.tag_block
    }

    pub fn footer(&self) -> &[u8] {
        &self.footer
    }
}

/// Page layout inside a single `.sdfdata` chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkPages {
    Single,
    Paged(Vec<u16>),
}

impl ChunkPages {
    /// Returns the number of pages in this chunk.
    pub fn len(&self) -> usize {
        match self {
            Self::Single => 1,
            Self::Paged(pages) => pages.len(),
        }
    }

    /// Returns `true` when page count is zero.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns individual `u16` page sizes when multi-page compression is used.
    pub fn paged_sizes(&self) -> Option<&[u16]> {
        match self {
            Self::Single => None,
            Self::Paged(pages) => Some(pages),
        }
    }
}

/// Location and compression descriptor for one chunk inside a `.sdfdata` part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdfChunk {
    pkg_id: u16,
    offset: u64,
    comp_size: u64,
    uncomp_size: u64,
    pages: ChunkPages,
    is_encrypted: bool,
    flags: u8,
    trailing_hash: u32,
}

impl SdfChunk {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        pkg_id: u16,
        offset: u64,
        comp_size: u64,
        uncomp_size: u64,
        pages: ChunkPages,
        is_encrypted: bool,
        flags: u8,
        trailing_hash: u32,
    ) -> Self {
        Self {
            pkg_id,
            offset,
            comp_size,
            uncomp_size,
            pages,
            is_encrypted,
            flags,
            trailing_hash,
        }
    }

    pub fn pkg_id(&self) -> u16 {
        self.pkg_id
    }

    /// Returns layer index (`0 = A`, `1 = B`, `2 = C`) derived from `pkg_id / 1000`.
    pub fn layer_index(&self) -> u8 {
        (self.pkg_id / 1000) as u8
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn compressed_size(&self) -> u64 {
        self.comp_size
    }

    pub fn uncompressed_size(&self) -> u64 {
        self.uncomp_size
    }

    pub fn pages(&self) -> &ChunkPages {
        &self.pages
    }

    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }

    pub fn is_compressed(&self) -> bool {
        self.comp_size != self.uncomp_size
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn trailing_hash(&self) -> u32 {
        self.trailing_hash
    }

    /// Returns the compression codec used for compressed pages of this chunk.
    pub fn codec(&self, game_id: u8) -> CompressionCodec {
        if !self.is_compressed() {
            CompressionCodec::None
        } else if game_id == 0 {
            CompressionCodec::Zlib
        } else {
            CompressionCodec::Oodle
        }
    }
}

/// Virtual file entry parsed from the `.sdftoc` binary trie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdfEntry {
    id: u32,
    path: String,
    kind: AssetKind,
    header_index: Option<u32>,
    chunks: Vec<SdfChunk>,
    uncompressed_size: u64,
    compressed_size: u64,
}

impl SdfEntry {
    pub(crate) fn new(
        id: u32,
        path: String,
        header_index: Option<u32>,
        chunks: Vec<SdfChunk>,
    ) -> Self {
        let kind = AssetKind::from_path(&path);
        let uncompressed_size = chunks
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.uncompressed_size()));
        let compressed_size = chunks
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.compressed_size()));
        Self {
            id,
            path,
            kind,
            header_index,
            chunks,
            uncompressed_size,
            compressed_size,
        }
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn kind(&self) -> AssetKind {
        self.kind
    }

    pub fn extension(&self) -> Option<&str> {
        self.path.rsplit_once('.').map(|(_, ext)| ext)
    }

    pub fn header_index(&self) -> Option<u32> {
        self.header_index
    }

    pub fn chunks(&self) -> &[SdfChunk] {
        &self.chunks
    }

    /// Sum of chunk uncompressed byte sizes (excluding any embedded TOC header).
    pub fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }

    /// Sum of chunk compressed byte sizes.
    pub fn compressed_size(&self) -> u64 {
        self.compressed_size
    }

    /// Returns `true` if any chunk has `is_encrypted` set.
    pub fn is_encrypted(&self) -> bool {
        self.chunks.iter().any(|c| c.is_encrypted())
    }

    /// Returns the active compression codec if any chunk is compressed.
    pub fn compression_codec(&self, game_id: u8) -> CompressionCodec {
        if self.chunks.iter().any(|c| c.is_compressed()) {
            if game_id == 0 {
                CompressionCodec::Zlib
            } else {
                CompressionCodec::Oodle
            }
        } else {
            CompressionCodec::None
        }
    }
}

pub(crate) struct ParsedToc {
    pub header: SdfTocHeader,
    pub dds_headers: Vec<Vec<u8>>,
    pub entries: Vec<SdfEntry>,
    pub loaded_keys: Option<KeyRing>,
}

/// Parses `.sdftoc` container bytes, decrypts and inflates the TOC stream
/// and decodes all trie file entries.
pub(crate) fn parse_sdftoc(
    raw: &[u8],
    explicit_keys: Option<&KeyRing>,
) -> Result<ParsedToc, TocError> {
    if raw.len() < 0x18 || &raw[0..4] != WEST_MAGIC {
        return Err(TocError::InvalidMagic);
    }

    let version = read_u32_le(raw, 4, "version")?;
    let hdr_size = if version <= 0x24 {
        if version == 0x17 {
            0x1C
        } else {
            0x18
        }
    } else {
        0x30
    };
    if raw.len() < hdr_size {
        return Err(TocError::Truncated("fixed header"));
    }

    let toc_uncomp_size = read_u32_le(raw, 8, "toc_uncomp_size")?;
    let toc_comp_size = read_u32_le(raw, 0x0C, "toc_comp_size")?;
    let unk10 = read_u32_le(raw, 0x10, "unk10")?;
    let dds_count = read_u32_le(raw, 0x14, "dds_count")?;
    let pkg_count = if hdr_size >= 0x1C {
        read_u32_le(raw, 0x18, "pkg_count")?
    } else {
        0
    };
    let unk1c = if hdr_size >= 0x20 {
        read_u32_le(raw, 0x1C, "unk1c")?
    } else {
        0
    };
    let variant_u16 = if hdr_size >= 0x2A {
        read_u16_le(raw, 0x28, "variant_u16")?
    } else {
        0
    };

    let cipher =
        SnowdropCipher::from_toc_version(version, variant_u16).ok_or(TocError::UnsupportedVersion(version))?;
    let game_id = cipher.game_id();

    let has_pkg_flag = if version <= 0x24 {
        let hdr_tag = ((raw[hdr_size - 1] as u32) << 24) | (unk1c & 0x00FF_FFFF);
        hdr_tag > 2
    } else {
        true
    };

    let mut pos = hdr_size;
    let tag_block = slice_checked(raw, pos, TAG_BLOCK_LEN, "tag block")?.to_vec();
    pos += TAG_BLOCK_LEN;

    let flag1 = *raw.get(pos).ok_or(TocError::Truncated("flag1"))?;
    let flag2 = *raw.get(pos + 1).ok_or(TocError::Truncated("flag2"))?;
    pos += 2;

    if flag1 != 0 {
        pos = pos
            .checked_add(FLAG1_BLOCK_LEN)
            .filter(|&end| end <= raw.len())
            .ok_or(TocError::Truncated("flag1 block"))?;
    }

    let unk1c_bytes = (unk1c as usize)
        .checked_mul(8)
        .ok_or(TocError::Truncated("unk1c table"))?;
    pos = pos
        .checked_add(unk1c_bytes)
        .filter(|&end| end <= raw.len())
        .ok_or(TocError::Truncated("unk1c table"))?;

    let mut locales = Vec::new();
    if flag2 != 0 {
        let loc_raw = slice_checked(raw, pos, LOCALE_BLOCK_LEN, "locale block")?;
        pos += LOCALE_BLOCK_LEN;
        for slot in loc_raw.as_chunks::<LOCALE_SLOT_LEN>().0 {
            let end = slot.iter().position(|&b| b == 0).unwrap_or(LOCALE_SLOT_LEN);
            if end > 0 {
                locales.push(String::from_utf8_lossy(&slot[..end]).into_owned());
            }
        }
    }

    let dds_entry_stride = if version == 0x17 {
        0x34usize
    } else if version > 0x17 {
        0x3Cusize
    } else {
        0usize
    };
    let dds_skip = (dds_count as usize)
        .checked_mul(dds_entry_stride)
        .ok_or(TocError::Truncated("dds table"))?;
    pos = pos
        .checked_add(dds_skip)
        .filter(|&end| end <= raw.len())
        .ok_or(TocError::Truncated("dds table"))?;

    let headers_bytes = (pkg_count as usize)
        .checked_mul(DDS_HEADER_RECORD_LEN)
        .ok_or(TocError::Truncated("embedded headers"))?;
    if pos
        .checked_add(headers_bytes)
        .is_none_or(|end| end > raw.len())
    {
        return Err(TocError::Truncated("embedded headers"));
    }

    let mut dds_headers = Vec::with_capacity(pkg_count as usize);
    for _ in 0..pkg_count {
        let rec = slice_checked(raw, pos, DDS_HEADER_RECORD_LEN, "embedded header")?;
        let rec_len = (read_u32_le(rec, 0, "embedded header length")? as usize).min(DDS_HEADER_MAX_DATA);
        dds_headers.push(rec[4..4 + rec_len].to_vec());
        pos += DDS_HEADER_RECORD_LEN;
    }

    let mut comp_payload = slice_checked(raw, pos, toc_comp_size as usize, "compressed TOC")?.to_vec();
    pos += toc_comp_size as usize;

    let footer_avail = raw.len().saturating_sub(pos).min(TAG_BLOCK_LEN);
    let footer = raw[pos..pos + footer_avail].to_vec();

    let mut loaded_keys = None;
    if cipher != SnowdropCipher::None {
        if let Some(keys) = explicit_keys {
            decrypt_snowdrop_payload(cipher, keys, &mut comp_payload).map_err(TocError::Decrypt)?;
        } else {
            let keys = KeyRing::load_default().map_err(TocError::Decrypt)?;
            decrypt_snowdrop_payload(cipher, &keys, &mut comp_payload)
                .map_err(TocError::Decrypt)?;
            loaded_keys = Some(keys);
        }
    }
    let toc_bytes = decompress_zlib(&comp_payload, Some(toc_uncomp_size as usize))?;

    let header = SdfTocHeader::from_parts(
        version,
        game_id,
        toc_uncomp_size,
        toc_comp_size,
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

    let entries = parse_toc_trie(&toc_bytes, &header)?;
    Ok(ParsedToc {
        header,
        dds_headers,
        entries,
        loaded_keys,
    })
}

fn parse_toc_trie(toc: &[u8], header: &SdfTocHeader) -> Result<Vec<SdfEntry>, TocError> {
    if toc.is_empty() {
        return Ok(Vec::new());
    }
    let pkg_count = header.embedded_header_count();
    let version = header.version();
    let is_v41_plus = version > 0x26;
    let has_pkg_flag = header.has_pkg_flag();

    let mut entries = Vec::new();
    let mut path_buf = Vec::with_capacity(256);
    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(256);
    let mut off = 0usize;
    let max_steps = toc.len().saturating_mul(4).max(1024);
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > max_steps {
            return Err(TocError::Truncated("trie traversal limit"));
        }
        if off >= toc.len() {
            return Err(TocError::Truncated("trie node tag"));
        }
        let tag = toc[off];
        off += 1;

        if tag == 0 {
            return Err(TocError::UnexpectedZeroTag(off - 1));
        }

        if tag <= 0x1F {
            let seg = slice_checked(toc, off, tag as usize, "path segment")?;
            path_buf.extend_from_slice(seg);
            off += tag as usize;
            continue;
        }

        if (0x41..=0x5A).contains(&tag) {
            let entry_id = u32::try_from(entries.len()).unwrap_or(u32::MAX);
            let path = decode_toc_path(&path_buf);

            if (tag & 0x0F) == 1 {
                entries.push(SdfEntry::new(entry_id, path, None, Vec::new()));
            } else {
                let num_chunks = ((tag - 1) & 0x0F).max(1) as usize;
                let (header_index, chunks) = parse_leaf_chunks(
                    toc,
                    &mut off,
                    num_chunks,
                    pkg_count,
                    is_v41_plus,
                    has_pkg_flag,
                )?;
                entries.push(SdfEntry::new(entry_id, path, header_index, chunks));
            }

            match stack.pop() {
                Some((next_off, restore_len)) => {
                    path_buf.truncate(restore_len);
                    off = next_off;
                }
                None => break,
            }
            continue;
        }

        let right_off = read_u32_le(toc, off, "trie right offset")? as usize;
        let next_left = off.checked_add(4).ok_or(TocError::Truncated("trie left offset"))?;
        if right_off < next_left || right_off >= toc.len() {
            return Err(TocError::Truncated("trie right offset"));
        }
        stack.push((right_off, path_buf.len()));
        off = next_left;
    }

    Ok(entries)
}

fn parse_leaf_chunks(
    toc: &[u8],
    off: &mut usize,
    num_chunks: usize,
    pkg_count: u32,
    is_v41_plus: bool,
    has_pkg_flag: bool,
) -> Result<(Option<u32>, Vec<SdfChunk>), TocError> {
    let mut header_index = None;
    let mut chunks = Vec::with_capacity(num_chunks);

    for idx in 0..num_chunks {
        if idx == 0 {
            *off = off
                .checked_add(4)
                .filter(|&end| end <= toc.len())
                .ok_or(TocError::Truncated("chunk 0 header prefix"))?;
            if pkg_count > 0 {
                let hf = *toc.get(*off).ok_or(TocError::Truncated("hdr_flag"))?;
                *off += 1;
                let hlen = (hf & 3) as usize;
                if hlen > 0 {
                    header_index = Some(read_le_int_u64(toc, *off, hlen, "hdr_idx")? as u32);
                    *off += hlen;
                }
            }
        }

        let cf = *toc.get(*off).ok_or(TocError::Truncated("chunk flags"))?;
        *off += 1;

        let ul = ((cf & 3) + 1) as usize;
        let uncomp_size = read_le_int_u64(toc, *off, ul, "chunk uncomp_size")?;
        *off += ul;

        let comp_size = if (cf & 0x20) != 0 {
            if is_v41_plus {
                let desc = slice_checked(toc, *off, 2, "v41 comp_size descriptor")?;
                let cl = desc[1] as usize;
                *off += 2;
                let val = read_le_int_u64(toc, *off, cl, "v41 chunk comp_size")?;
                *off += cl;
                val
            } else {
                let val = read_le_int_u64(toc, *off, ul, "chunk comp_size")?;
                *off += ul;
                val
            }
        } else {
            uncomp_size
        };

        let ol = ((cf >> 2) & 7) as usize;
        let offset = if ol == 0 {
            8
        } else {
            let val = read_le_int_u64(toc, *off, ol, "chunk offset")?;
            *off += ol;
            val
        };

        let pkg_id = if is_v41_plus || has_pkg_flag {
            let val = read_u16_le(toc, *off, "chunk pkg_id")?;
            *off += 2;
            val
        } else {
            0
        };

        let use_pages = (cf & 0x20) != 0
            && uncomp_size >= 0x10001
            && (!is_v41_plus || (cf & 0x40) == 0);
        let pages = if use_pages {
            let npages_u64 = uncomp_size
                .checked_add(0xFFFF)
                .ok_or(TocError::Truncated("chunk page count"))?
                >> 16;
            let npages = usize::try_from(npages_u64)
                .map_err(|_| TocError::Truncated("chunk page count"))?;
            let page_table_len = npages
                .checked_mul(2)
                .ok_or(TocError::Truncated("chunk page sizes"))?;
            let page_bytes = slice_checked(toc, *off, page_table_len, "chunk page sizes")?;
            let mut list = Vec::with_capacity(npages);
            for pair in page_bytes.as_chunks::<2>().0 {
                list.push(u16::from_le_bytes(*pair));
            }
            *off += page_table_len;
            ChunkPages::Paged(list)
        } else {
            ChunkPages::Single
        };

        let trailing_hash = read_u32_le(toc, *off, "chunk trailing u32")?;
        *off += 4;

        let is_encrypted = if is_v41_plus {
            ((cf >> 7) & 1) != 0
        } else {
            ((cf >> 6) & 1) != 0
        };

        chunks.push(SdfChunk::new(
            pkg_id,
            offset,
            comp_size,
            uncomp_size,
            pages,
            is_encrypted,
            cf,
            trailing_hash,
        ));
    }

    Ok((header_index, chunks))
}

fn decode_toc_path(bytes: &[u8]) -> String {
    if bytes.is_ascii() {
        return String::from_utf8(bytes.to_vec()).unwrap_or_default();
    }
    // Non-ASCII bytes in Snowdrop TOC paths use Latin-1 encoding.
    let mut expanded = Vec::with_capacity(bytes.len() + 8);
    for &b in bytes {
        if (b & 0x80) != 0 {
            expanded.push((b >> 6) | 0xC0);
            expanded.push(b & 0xBF);
        } else {
            expanded.push(b);
        }
    }
    String::from_utf8_lossy(&expanded).into_owned()
}

fn slice_checked<'a>(
    buf: &'a [u8],
    off: usize,
    len: usize,
    label: &'static str,
) -> Result<&'a [u8], TocError> {
    let end = off.checked_add(len).ok_or(TocError::Truncated(label))?;
    buf.get(off..end).ok_or(TocError::Truncated(label))
}

fn read_u16_le(buf: &[u8], off: usize, label: &'static str) -> Result<u16, TocError> {
    let s = slice_checked(buf, off, 2, label)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize, label: &'static str) -> Result<u32, TocError> {
    let s = slice_checked(buf, off, 4, label)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_int_u64(
    buf: &[u8],
    off: usize,
    nbytes: usize,
    label: &'static str,
) -> Result<u64, TocError> {
    if nbytes > 8 {
        return Err(TocError::Truncated(label));
    }
    let s = slice_checked(buf, off, nbytes, label)?;
    let mut val = 0u64;
    for (idx, &b) in s.iter().enumerate() {
        val |= (b as u64) << (idx * 8);
    }
    Ok(val)
}
