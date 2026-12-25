//! Snowdrop `STF\x02` / `DDS ` texture inspector, DDS converter, BC1-BC7 decoder and PNG exporter.

use std::io::Cursor as IoCursor;

use serde::Serialize;

use super::{hex_preview, FormatError};

const MAGIC_STF2: [u8; 4] = *b"STF\x02";
const MAGIC_DDS: [u8; 4] = *b"DDS ";
const FOURCC_DX10: u32 = u32::from_le_bytes(*b"DX10");
const FOURCC_DXT1: u32 = u32::from_le_bytes(*b"DXT1");
const FOURCC_DXT3: u32 = u32::from_le_bytes(*b"DXT3");
const FOURCC_DXT5: u32 = u32::from_le_bytes(*b"DXT5");
const FOURCC_ATI1: u32 = u32::from_le_bytes(*b"ATI1");
const FOURCC_ATI2: u32 = u32::from_le_bytes(*b"ATI2");
const FOURCC_BC4U: u32 = u32::from_le_bytes(*b"BC4U");
const FOURCC_BC4S: u32 = u32::from_le_bytes(*b"BC4S");
const FOURCC_BC5U: u32 = u32::from_le_bytes(*b"BC5U");
const FOURCC_BC5S: u32 = u32::from_le_bytes(*b"BC5S");
const FOURCC_A2XY: u32 = u32::from_le_bytes(*b"A2XY");
const FOURCC_NVTT: u32 = u32::from_le_bytes(*b"NVTT");

const STF_HEADER_LEN: usize = 0x4C;
const DDS_HEADER_LEN: usize = 0x80;
const DX10_HEADER_LEN: usize = 0x14;
const DDS_PREFIX_LEN: usize = 0x20;
const DDPF_FOURCC: u32 = 0x4;
const DDS_RESOURCE_MISC_TEXTURECUBE: u32 = 0x4;

/// Container kind detected for a Snowdrop texture payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextureContainerKind {
    Stf2,
    Dds,
    DdsPrefixed,
}

/// Metadata parsed from a Snowdrop `STF\x02` or standard `DDS ` texture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TextureMetadata {
    container_kind: TextureContainerKind,
    width: u32,
    height: u32,
    depth: u32,
    array_size: u32,
    mip_count: u32,
    dxgi_format: u32,
    dxgi_name: &'static str,
    stf_format: Option<u8>,
    is_srgb: bool,
    is_3d: bool,
    is_block_compressed: bool,
    trailing_metadata_bytes: usize,
}

impl TextureMetadata {
    pub fn container_kind(&self) -> TextureContainerKind {
        self.container_kind
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    pub fn array_size(&self) -> u32 {
        self.array_size
    }

    pub fn mip_count(&self) -> u32 {
        self.mip_count
    }

    pub fn dxgi_format(&self) -> u32 {
        self.dxgi_format
    }

    pub fn dxgi_name(&self) -> &'static str {
        self.dxgi_name
    }

    pub fn stf_format(&self) -> Option<u8> {
        self.stf_format
    }

    pub fn is_srgb(&self) -> bool {
        self.is_srgb
    }

    pub fn is_3d(&self) -> bool {
        self.is_3d
    }

    pub fn is_block_compressed(&self) -> bool {
        self.is_block_compressed
    }

    pub fn trailing_metadata_bytes(&self) -> usize {
        self.trailing_metadata_bytes
    }
}

/// Per-channel summary statistics over a decoded RGBA8 image.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RgbaChannelStats {
    r_nonzero_ratio: f32,
    g_nonzero_ratio: f32,
    b_nonzero_ratio: f32,
    a_nonzero_ratio: f32,
    r_mean: f32,
    g_mean: f32,
    b_mean: f32,
    a_mean: f32,
    min_rgba: [u8; 4],
    max_rgba: [u8; 4],
}

impl RgbaChannelStats {
    /// Computes per-channel non-zero ratios, means and min/max bounds over tightly packed RGBA8 bytes.
    pub fn from_rgba8(rgba: &[u8]) -> Self {
        let pixels = rgba.len() / 4;
        if pixels == 0 {
            return Self {
                r_nonzero_ratio: 0.0,
                g_nonzero_ratio: 0.0,
                b_nonzero_ratio: 0.0,
                a_nonzero_ratio: 0.0,
                r_mean: 0.0,
                g_mean: 0.0,
                b_mean: 0.0,
                a_mean: 0.0,
                min_rgba: [0; 4],
                max_rgba: [0; 4],
            };
        }

        let mut nz = [0u64; 4];
        let mut sums = [0u64; 4];
        let mut min_v = [255u8; 4];
        let mut max_v = [0u8; 4];
        for px in rgba.as_chunks::<4>().0 {
            for c in 0..4 {
                let v = px[c];
                if v != 0 {
                    nz[c] += 1;
                }
                sums[c] += v as u64;
                if v < min_v[c] {
                    min_v[c] = v;
                }
                if v > max_v[c] {
                    max_v[c] = v;
                }
            }
        }
        let denom = pixels as f64;
        Self {
            r_nonzero_ratio: (nz[0] as f64 / denom) as f32,
            g_nonzero_ratio: (nz[1] as f64 / denom) as f32,
            b_nonzero_ratio: (nz[2] as f64 / denom) as f32,
            a_nonzero_ratio: (nz[3] as f64 / denom) as f32,
            r_mean: (sums[0] as f64 / (denom * 255.0)) as f32,
            g_mean: (sums[1] as f64 / (denom * 255.0)) as f32,
            b_mean: (sums[2] as f64 / (denom * 255.0)) as f32,
            a_mean: (sums[3] as f64 / (denom * 255.0)) as f32,
            min_rgba: min_v,
            max_rgba: max_v,
        }
    }

    pub fn r_nonzero_ratio(&self) -> f32 {
        self.r_nonzero_ratio
    }

    pub fn g_nonzero_ratio(&self) -> f32 {
        self.g_nonzero_ratio
    }

    pub fn b_nonzero_ratio(&self) -> f32 {
        self.b_nonzero_ratio
    }

    pub fn a_nonzero_ratio(&self) -> f32 {
        self.a_nonzero_ratio
    }

    pub fn r_mean(&self) -> f32 {
        self.r_mean
    }

    pub fn g_mean(&self) -> f32 {
        self.g_mean
    }

    pub fn b_mean(&self) -> f32 {
        self.b_mean
    }

    pub fn a_mean(&self) -> f32 {
        self.a_mean
    }

    pub fn min_rgba(&self) -> [u8; 4] {
        self.min_rgba
    }

    pub fn max_rgba(&self) -> [u8; 4] {
        self.max_rgba
    }
}

/// Decoded RGBA8 mip 0 image with channel statistics.
#[derive(Debug, Clone)]
pub struct DecodedImage {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    channel_stats: RgbaChannelStats,
}

impl DecodedImage {
    fn new(width: u32, height: u32, rgba: Vec<u8>) -> Self {
        let channel_stats = RgbaChannelStats::from_rgba8(&rgba);
        Self {
            width,
            height,
            rgba,
            channel_stats,
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    pub fn into_rgba(self) -> Vec<u8> {
        self.rgba
    }

    pub fn channel_stats(&self) -> RgbaChannelStats {
        self.channel_stats
    }

    /// Downscales this image with a box filter if either dimension exceeds `max_dim`.
    pub fn downscale_if_needed(&self, max_dim: u32) -> Self {
        if max_dim == 0
            || self.width == 0
            || self.height == 0
            || (self.width <= max_dim && self.height <= max_dim)
        {
            return self.clone();
        }
        let scale = (max_dim as f64) / (self.width.max(self.height) as f64);
        let dst_w = ((self.width as f64 * scale).round() as u32).max(1);
        let dst_h = ((self.height as f64 * scale).round() as u32).max(1);
        let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
        for dy in 0..dst_h {
            let y0 = ((dy as u64) * (self.height as u64) / (dst_h as u64)) as u32;
            let y1 = ((((dy + 1) as u64) * (self.height as u64) / (dst_h as u64)) as u32)
                .max(y0 + 1)
                .min(self.height);
            for dx in 0..dst_w {
                let x0 = ((dx as u64) * (self.width as u64) / (dst_w as u64)) as u32;
                let x1 = ((((dx + 1) as u64) * (self.width as u64) / (dst_w as u64)) as u32)
                    .max(x0 + 1)
                    .min(self.width);
                let mut acc = [0u64; 4];
                let mut count = 0u64;
                for sy in y0..y1 {
                    let row = (sy as usize) * (self.width as usize) * 4;
                    for sx in x0..x1 {
                        let off = row + (sx as usize) * 4;
                        acc[0] += self.rgba[off] as u64;
                        acc[1] += self.rgba[off + 1] as u64;
                        acc[2] += self.rgba[off + 2] as u64;
                        acc[3] += self.rgba[off + 3] as u64;
                        count += 1;
                    }
                }
                let dst_off = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
                for c in 0..4 {
                    out[dst_off + c] = ((acc[c] + count / 2) / count) as u8;
                }
            }
        }
        Self::new(dst_w, dst_h, out)
    }
}

#[derive(Debug, Clone, Copy)]
struct DxgiLayout {
    dxgi: u32,
    name: &'static str,
    block_dim: u32,
    bytes_per_element: usize,
    is_srgb: bool,
}

fn stf_format_to_dxgi(fmt_byte: u8) -> Option<u32> {
    let dxgi = match fmt_byte {
        0x03 => 91,
        0x04 => 87,
        0x05 => 2,
        0x06 => 6,
        0x07 => 10,
        0x08 => 16,
        0x09 => 17,
        0x0A => 11,
        0x0B => 13,
        0x0C => 14,
        0x0D => 29,
        0x0E => 28,
        0x0F => 30,
        0x10 => 34,
        0x11 => 35,
        0x12 => 36,
        0x13 => 37,
        0x14 => 38,
        0x15 => 41,
        0x16 => 45,
        0x17 => 49,
        0x19 => 56,
        0x1B => 61,
        0x1C => 72,
        0x1D => 71,
        0x1E => 75,
        0x1F => 74,
        0x20 => 78,
        0x21 => 77,
        0x39 => 24,
        0x41 => 58,
        0x42 => 59,
        0x43 => 63,
        0x44 => 64,
        0x45 => 80,
        0x46 => 81,
        0x47 => 83,
        0x48 => 84,
        0x49 => 95,
        0x4A => 96,
        0x4B => 98,
        0x4C => 99,
        _ => return None,
    };
    Some(dxgi)
}

fn dxgi_layout(dxgi: u32) -> Option<DxgiLayout> {
    let (name, block_dim, bpe, is_srgb) = match dxgi {
        2 => ("R32G32B32A32_FLOAT", 1, 16, false),
        6 => ("R32G32B32_FLOAT", 1, 12, false),
        10 => ("R16G16B16A16_FLOAT", 1, 8, false),
        11 => ("R16G16B16A16_UNORM", 1, 8, false),
        13 => ("R16G16B16A16_SNORM", 1, 8, false),
        14 => ("R16G16B16A16_SINT", 1, 8, false),
        16 => ("R32G32_FLOAT", 1, 8, false),
        17 => ("R32G32_UINT", 1, 8, false),
        24 => ("R10G10B10A2_UNORM", 1, 4, false),
        28 => ("R8G8B8A8_UNORM", 1, 4, false),
        29 => ("R8G8B8A8_UNORM_SRGB", 1, 4, true),
        30 => ("R8G8B8A8_UINT", 1, 4, false),
        34 => ("R16G16_FLOAT", 1, 4, false),
        35 => ("R16G16_UNORM", 1, 4, false),
        36 => ("R16G16_UINT", 1, 4, false),
        37 => ("R16G16_SNORM", 1, 4, false),
        38 => ("R16G16_SINT", 1, 4, false),
        41 => ("R32_FLOAT", 1, 4, false),
        45 => ("D24_UNORM_S8_UINT", 1, 4, false),
        49 => ("R8G8_UNORM", 1, 2, false),
        54 => ("R16_FLOAT", 1, 2, false),
        56 => ("R16_UNORM", 1, 2, false),
        58 => ("R16_SNORM", 1, 2, false),
        59 => ("R16_SINT", 1, 2, false),
        61 => ("R8_UNORM", 1, 1, false),
        63 => ("R8_SNORM", 1, 1, false),
        64 => ("R8_SINT", 1, 1, false),
        65 => ("A8_UNORM", 1, 1, false),
        71 => ("BC1_UNORM", 4, 8, false),
        72 => ("BC1_UNORM_SRGB", 4, 8, true),
        74 => ("BC2_UNORM", 4, 16, false),
        75 => ("BC2_UNORM_SRGB", 4, 16, true),
        77 => ("BC3_UNORM", 4, 16, false),
        78 => ("BC3_UNORM_SRGB", 4, 16, true),
        80 => ("BC4_UNORM", 4, 8, false),
        81 => ("BC4_SNORM", 4, 8, false),
        83 => ("BC5_UNORM", 4, 16, false),
        84 => ("BC5_SNORM", 4, 16, false),
        85 => ("B5G6R5_UNORM", 1, 2, false),
        87 => ("B8G8R8A8_UNORM", 1, 4, false),
        88 => ("B8G8R8X8_UNORM", 1, 4, false),
        91 => ("B8G8R8A8_UNORM_SRGB", 1, 4, true),
        95 => ("BC6H_UF16", 4, 16, false),
        96 => ("BC6H_SF16", 4, 16, false),
        98 => ("BC7_UNORM", 4, 16, false),
        99 => ("BC7_UNORM_SRGB", 4, 16, true),
        115 => ("B4G4R4A4_UNORM", 1, 2, false),
        _ => return None,
    };
    Some(DxgiLayout {
        dxgi,
        name,
        block_dim,
        bytes_per_element: bpe,
        is_srgb,
    })
}

fn calc_mip_size(layout: DxgiLayout, width: u32, height: u32, depth: u32) -> Option<usize> {
    let bw = if layout.block_dim > 1 {
        width.div_ceil(layout.block_dim).max(1) as usize
    } else {
        width.max(1) as usize
    };
    let bh = if layout.block_dim > 1 {
        height.div_ceil(layout.block_dim).max(1) as usize
    } else {
        height.max(1) as usize
    };
    bw.checked_mul(bh)?
        .checked_mul(depth.max(1) as usize)?
        .checked_mul(layout.bytes_per_element)
}

struct ParsedTexture<'a> {
    meta: TextureMetadata,
    layout: DxgiLayout,
    surfaces: Vec<Vec<&'a [u8]>>,
}

impl<'a> ParsedTexture<'a> {
    fn mip0(&self) -> Option<&'a [u8]> {
        self.surfaces.first().and_then(|e| e.first()).copied()
    }
}

/// Inspects a Snowdrop `STF\x02`, standard `DDS ` or `0x20`-byte prefixed `DDS ` payload.
pub fn inspect_texture(data: &[u8]) -> Result<TextureMetadata, FormatError> {
    inspect_texture_header(data, data.len())
}

/// Inspects a texture header from `prefix` while validating pixel bounds against `total_len`.
pub fn inspect_texture_header(
    prefix: &[u8],
    total_len: usize,
) -> Result<TextureMetadata, FormatError> {
    let effective_len = total_len.max(prefix.len());
    if prefix.len() < 4 {
        return Err(FormatError::Truncated {
            context: "texture magic",
            needed: 4,
            available: prefix.len(),
        });
    }
    if prefix[..4] == MAGIC_STF2 {
        let header = parse_stf2_header(prefix, effective_len)?;
        return Ok(header.meta);
    }
    if prefix[..4] == MAGIC_DDS {
        let header = parse_dds_header(prefix, effective_len, TextureContainerKind::Dds)?;
        return Ok(header.meta);
    }
    if prefix.len() >= DDS_PREFIX_LEN + DDS_HEADER_LEN
        && prefix[DDS_PREFIX_LEN..DDS_PREFIX_LEN + 4] == MAGIC_DDS
    {
        let header = parse_dds_header(
            &prefix[DDS_PREFIX_LEN..],
            effective_len.saturating_sub(DDS_PREFIX_LEN),
            TextureContainerKind::DdsPrefixed,
        )?;
        return Ok(header.meta);
    }
    Err(FormatError::InvalidMagic {
        expected: "STF\\x02 or DDS ",
        actual: hex_preview(&prefix[..4]),
    })
}

/// Converts a Snowdrop `STF\x02` texture into a standard `DDS ` + `DX10` file or normalizes `DDS ` inputs.
pub fn convert_to_dds(data: &[u8]) -> Result<Vec<u8>, FormatError> {
    let parsed = parse_texture(data)?;
    if parsed.meta.container_kind == TextureContainerKind::Dds {
        return Ok(data.to_vec());
    }
    if parsed.meta.container_kind == TextureContainerKind::DdsPrefixed {
        return Ok(data[DDS_PREFIX_LEN..].to_vec());
    }
    Ok(assemble_dds_dx10(&parsed))
}

/// Decodes mip 0 of a `STF\x02` or `DDS ` texture into RGBA8 pixel bytes and channel statistics.
pub fn decode_rgba8(data: &[u8]) -> Result<DecodedImage, FormatError> {
    let parsed = parse_texture(data)?;
    let mip0 = parsed
        .mip0()
        .ok_or_else(|| FormatError::InvalidData("texture contains no mip levels".to_string()))?;
    let w = parsed.meta.width;
    let h = parsed.meta.height;
    let rgba = decode_surface_to_rgba8(parsed.layout.dxgi, w, h, mip0)?;
    Ok(DecodedImage::new(w, h, rgba))
}

/// Encodes a `DecodedImage` into PNG bytes using `png`.
pub fn encode_png_rgba8(image: &DecodedImage) -> Result<Vec<u8>, FormatError> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(IoCursor::new(&mut out), image.width, image.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| FormatError::PngEncode(e.to_string()))?;
        writer
            .write_image_data(&image.rgba)
            .map_err(|e| FormatError::PngEncode(e.to_string()))?;
    }
    Ok(out)
}

/// Decodes a Snowdrop texture payload (optionally downscaling to `max_dimension`) and encodes PNG preview bytes.
pub fn export_png_preview(
    data: &[u8],
    max_dimension: Option<u32>,
) -> Result<(Vec<u8>, TextureMetadata, RgbaChannelStats), FormatError> {
    let parsed = parse_texture(data)?;
    let mip0 = parsed
        .mip0()
        .ok_or_else(|| FormatError::InvalidData("texture contains no mip levels".to_string()))?;
    let full_rgba = decode_surface_to_rgba8(
        parsed.layout.dxgi,
        parsed.meta.width,
        parsed.meta.height,
        mip0,
    )?;
    let full = DecodedImage::new(parsed.meta.width, parsed.meta.height, full_rgba);
    let stats = full.channel_stats();
    let preview = match max_dimension {
        Some(limit) if limit > 0 => full.downscale_if_needed(limit),
        _ => full,
    };
    let png_bytes = encode_png_rgba8(&preview)?;
    Ok((png_bytes, parsed.meta, stats))
}

fn parse_texture(data: &[u8]) -> Result<ParsedTexture<'_>, FormatError> {
    if data.len() < 4 {
        return Err(FormatError::Truncated {
            context: "texture magic",
            needed: 4,
            available: data.len(),
        });
    }
    if data[..4] == MAGIC_STF2 {
        return parse_stf2(data);
    }
    if data[..4] == MAGIC_DDS {
        return parse_dds(data, TextureContainerKind::Dds);
    }
    if data.len() >= DDS_PREFIX_LEN + DDS_HEADER_LEN
        && data[DDS_PREFIX_LEN..DDS_PREFIX_LEN + 4] == MAGIC_DDS
    {
        return parse_dds(&data[DDS_PREFIX_LEN..], TextureContainerKind::DdsPrefixed);
    }
    Err(FormatError::InvalidMagic {
        expected: "STF\\x02 or DDS ",
        actual: hex_preview(&data[..4]),
    })
}

struct ParsedStf2Header {
    meta: TextureMetadata,
    layout: DxgiLayout,
    per_elem_mip_sizes: Vec<usize>,
}

fn parse_stf2_header(data: &[u8], total_len: usize) -> Result<ParsedStf2Header, FormatError> {
    if data.len() < STF_HEADER_LEN {
        return Err(FormatError::Truncated {
            context: "STF\\x02 header",
            needed: STF_HEADER_LEN,
            available: data.len(),
        });
    }
    let q = u64::from_le_bytes(data[4..12].try_into().expect("8 bytes"));
    let fmt_byte = (q & 0xFF) as u8;
    let dxgi_code = stf_format_to_dxgi(fmt_byte).ok_or_else(|| {
        FormatError::UnsupportedFormat(format!("unsupported STF format byte 0x{fmt_byte:02x}"))
    })?;
    let layout = dxgi_layout(dxgi_code).ok_or_else(|| {
        FormatError::UnsupportedFormat(format!("unmapped DXGI format {dxgi_code}"))
    })?;

    let dim_type = ((q >> 8) & 3) as u32;
    let width = (((q >> 10) & 0x7FFF) as u32).max(1);
    let height = (((q >> 25) & 0x7FFF) as u32).max(1);
    let depth_or_array = ((q >> 40) & 0x7FF) as u32;
    let is_3d = dim_type == 2;
    let depth = if is_3d { depth_or_array.max(1) } else { 1 };
    let array_size = if is_3d { 1 } else { depth_or_array.max(1) };

    let base_mips = ((q >> 56) & 0xF) as u32;
    let extra_sel = ((q >> 60) & 3) as usize;
    let extra_mips = if extra_sel != 0 {
        let off = 8 + extra_sel * 4;
        let word = u32::from_le_bytes(data[off..off + 4].try_into().expect("4 bytes"));
        (word >> 23) & 0xF
    } else {
        0
    };
    let mip_count = (base_mips + extra_mips).max(1);

    let mut per_elem_mip_sizes = Vec::with_capacity(mip_count as usize);
    let (mut mw, mut mh, mut md) = (width, height, depth);
    for _ in 0..mip_count {
        let slice_bytes = calc_mip_size(layout, mw, mh, md).ok_or_else(|| {
            FormatError::InvalidData("STF mipmap size overflow".to_string())
        })?;
        slice_bytes.checked_mul(array_size as usize).ok_or_else(|| {
            FormatError::InvalidData("STF mipmap array size overflow".to_string())
        })?;
        per_elem_mip_sizes.push(slice_bytes);
        mw = (mw >> 1).max(1);
        mh = (mh >> 1).max(1);
        md = (md >> 1).max(1);
    }

    // STF payloads store mips smallest-to-largest; mips of at least 0x1000 bytes align to (cursor & 0xF) == 0xC.
    let mut cursor = STF_HEADER_LEN;
    for &slice_bytes in per_elem_mip_sizes.iter().rev() {
        let sz = slice_bytes.checked_mul(array_size as usize).ok_or_else(|| {
            FormatError::InvalidData("STF mipmap array size overflow".to_string())
        })?;
        if sz >= 0x1000 && (cursor & 0xF) != 0xC {
            let align_rem = cursor
                .checked_add(4)
                .ok_or_else(|| FormatError::InvalidData("STF mipmap cursor overflow".to_string()))?
                & 0xF;
            cursor = cursor
                .checked_sub(align_rem)
                .and_then(|c| c.checked_add(0x10))
                .ok_or_else(|| FormatError::InvalidData("STF mipmap cursor overflow".to_string()))?;
        }
        let end = cursor.checked_add(sz).ok_or_else(|| {
            FormatError::InvalidData("STF mipmap cursor overflow".to_string())
        })?;
        if end > total_len {
            return Err(FormatError::Truncated {
                context: "STF mipmap data",
                needed: end,
                available: total_len,
            });
        }
        cursor = end;
    }
    let trailing_metadata_bytes = total_len.saturating_sub(cursor);

    let meta = TextureMetadata {
        container_kind: TextureContainerKind::Stf2,
        width,
        height,
        depth,
        array_size,
        mip_count,
        dxgi_format: layout.dxgi,
        dxgi_name: layout.name,
        stf_format: Some(fmt_byte),
        is_srgb: layout.is_srgb,
        is_3d,
        is_block_compressed: layout.block_dim > 1,
        trailing_metadata_bytes,
    };
    Ok(ParsedStf2Header {
        meta,
        layout,
        per_elem_mip_sizes,
    })
}

fn parse_stf2(data: &[u8]) -> Result<ParsedTexture<'_>, FormatError> {
    let header = parse_stf2_header(data, data.len())?;
    let array_size = header.meta.array_size as usize;

    let mut mip_blocks_smallest_first: Vec<(&[u8], usize)> =
        Vec::with_capacity(header.per_elem_mip_sizes.len());
    let mut cursor = STF_HEADER_LEN;
    for &slice_bytes in header.per_elem_mip_sizes.iter().rev() {
        let sz = slice_bytes.checked_mul(array_size).ok_or_else(|| {
            FormatError::InvalidData("STF mipmap array size overflow".to_string())
        })?;
        if sz >= 0x1000 && (cursor & 0xF) != 0xC {
            let align_rem = cursor
                .checked_add(4)
                .ok_or_else(|| FormatError::InvalidData("STF mipmap cursor overflow".to_string()))?
                & 0xF;
            cursor = cursor
                .checked_sub(align_rem)
                .and_then(|c| c.checked_add(0x10))
                .ok_or_else(|| FormatError::InvalidData("STF mipmap cursor overflow".to_string()))?;
        }
        let end = cursor.checked_add(sz).ok_or_else(|| {
            FormatError::InvalidData("STF mipmap cursor overflow".to_string())
        })?;
        if end > data.len() {
            return Err(FormatError::Truncated {
                context: "STF mipmap data",
                needed: end,
                available: data.len(),
            });
        }
        mip_blocks_smallest_first.push((&data[cursor..end], slice_bytes));
        cursor = end;
    }
    mip_blocks_smallest_first.reverse();

    // Transpose STF mip-major layout into DDS element-major layout (surfaces[elem][mip]).
    let mip_count = mip_blocks_smallest_first.len();
    let mut surfaces: Vec<Vec<&[u8]>> = (0..array_size)
        .map(|_| Vec::with_capacity(mip_count))
        .collect();
    for (mip_block, slice_bytes) in mip_blocks_smallest_first {
        for (elem, elem_mips) in surfaces.iter_mut().enumerate() {
            let start = elem * slice_bytes;
            elem_mips.push(&mip_block[start..start + slice_bytes]);
        }
    }

    Ok(ParsedTexture {
        meta: header.meta,
        layout: header.layout,
        surfaces,
    })
}

struct ParsedDdsHeader {
    meta: TextureMetadata,
    layout: DxgiLayout,
    data_off: usize,
    mip_sizes: Vec<usize>,
}

fn parse_dds_header(
    data: &[u8],
    total_len: usize,
    container_kind: TextureContainerKind,
) -> Result<ParsedDdsHeader, FormatError> {
    if data.len() < DDS_HEADER_LEN {
        return Err(FormatError::Truncated {
            context: "DDS header",
            needed: DDS_HEADER_LEN,
            available: data.len(),
        });
    }
    let read_u32 = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().expect("4B"));
    let height = read_u32(12).max(1);
    let width = read_u32(16).max(1);
    let raw_depth = read_u32(24);
    let mip_count = read_u32(28).max(1);
    let nvtt_tag = read_u32(68);
    let pf_flags = read_u32(80);
    let fourcc = read_u32(84);
    let rgb_bits = read_u32(88);
    let r_mask = read_u32(92);
    let g_mask = read_u32(96);
    let b_mask = read_u32(100);
    let a_mask = read_u32(104);
    let caps2 = read_u32(112);

    let mut data_off = DDS_HEADER_LEN;
    let mut is_3d = (caps2 & 0x0020_0000) != 0;
    let mut array_size: u32 = if (caps2 & 0x200) != 0 {
        (caps2 & 0xFC00).count_ones().max(1)
    } else {
        1
    };

    let mut dxgi_code = if (pf_flags & DDPF_FOURCC) != 0 && fourcc == FOURCC_DX10 {
        if data.len() < DDS_HEADER_LEN + DX10_HEADER_LEN {
            return Err(FormatError::Truncated {
                context: "DDS DX10 header",
                needed: DDS_HEADER_LEN + DX10_HEADER_LEN,
                available: data.len(),
            });
        }
        data_off += DX10_HEADER_LEN;
        let fmt = read_u32(DDS_HEADER_LEN);
        let res_dim = read_u32(DDS_HEADER_LEN + 4);
        let misc_flag = read_u32(DDS_HEADER_LEN + 8);
        let dx10_arr = read_u32(DDS_HEADER_LEN + 12).max(1);
        if res_dim == 4 {
            is_3d = true;
            array_size = 1;
        } else if (misc_flag & DDS_RESOURCE_MISC_TEXTURECUBE) != 0 {
            array_size = dx10_arr.checked_mul(6).ok_or_else(|| {
                FormatError::InvalidData("DDS DX10 cubemap array size overflow".to_string())
            })?;
        } else {
            array_size = dx10_arr;
        }
        fmt
    } else if (pf_flags & DDPF_FOURCC) != 0 {
        legacy_fourcc_to_dxgi(fourcc).ok_or_else(|| {
            FormatError::UnsupportedFormat(format!("unsupported DDS FourCC 0x{fourcc:08x}"))
        })?
    } else {
        legacy_bitmasks_to_dxgi(rgb_bits, r_mask, g_mask, b_mask, a_mask).ok_or_else(|| {
            FormatError::UnsupportedFormat(format!(
                "unsupported uncompressed DDS pixel format ({rgb_bits}bpp masks {r_mask:#x}/{g_mask:#x}/{b_mask:#x}/{a_mask:#x})"
            ))
        })?
    };

    if nvtt_tag == FOURCC_NVTT && (pf_flags & 0x4000_0000) != 0 {
        dxgi_code = match dxgi_code {
            28 => 29,
            71 => 72,
            74 => 75,
            77 => 78,
            87 => 91,
            98 => 99,
            other => other,
        };
    }

    let layout = dxgi_layout(dxgi_code).ok_or_else(|| {
        FormatError::UnsupportedFormat(format!("unsupported DXGI format {dxgi_code}"))
    })?;
    let depth = if is_3d { raw_depth.max(1) } else { 1 };

    let mut mip_sizes = Vec::with_capacity((mip_count as usize).min(64));
    let mut per_elem_bytes = 0usize;
    let (mut mw, mut mh, mut md) = (width, height, depth);
    for level in 0..mip_count {
        let sz = calc_mip_size(layout, mw, mh, md).ok_or_else(|| {
            FormatError::InvalidData(format!("DDS mip {level} size overflow"))
        })?;
        per_elem_bytes = per_elem_bytes.checked_add(sz).ok_or_else(|| {
            FormatError::InvalidData("DDS mip chain size overflow".to_string())
        })?;
        mip_sizes.push(sz);
        mw = (mw >> 1).max(1);
        mh = (mh >> 1).max(1);
        md = (md >> 1).max(1);
    }

    let total_pixel_bytes = per_elem_bytes
        .checked_mul(array_size as usize)
        .ok_or_else(|| FormatError::InvalidData("DDS array pixel size overflow".to_string()))?;
    let needed = data_off
        .checked_add(total_pixel_bytes)
        .ok_or_else(|| FormatError::InvalidData("DDS data offset overflow".to_string()))?;
    if needed > total_len {
        return Err(FormatError::Truncated {
            context: "DDS pixel data",
            needed,
            available: total_len,
        });
    }

    let meta = TextureMetadata {
        container_kind,
        width,
        height,
        depth,
        array_size,
        mip_count,
        dxgi_format: layout.dxgi,
        dxgi_name: layout.name,
        stf_format: None,
        is_srgb: layout.is_srgb,
        is_3d,
        is_block_compressed: layout.block_dim > 1,
        trailing_metadata_bytes: total_len.saturating_sub(needed),
    };
    Ok(ParsedDdsHeader {
        meta,
        layout,
        data_off,
        mip_sizes,
    })
}

fn parse_dds(
    data: &[u8],
    container_kind: TextureContainerKind,
) -> Result<ParsedTexture<'_>, FormatError> {
    let header = parse_dds_header(data, data.len(), container_kind)?;
    let array_size = header.meta.array_size as usize;
    let mut surfaces: Vec<Vec<&[u8]>> = Vec::with_capacity(array_size);
    let mut cursor = header.data_off;
    for _ in 0..array_size {
        let mut elem_mips = Vec::with_capacity(header.mip_sizes.len());
        for &sz in &header.mip_sizes {
            let end = cursor + sz;
            elem_mips.push(&data[cursor..end]);
            cursor = end;
        }
        surfaces.push(elem_mips);
    }

    Ok(ParsedTexture {
        meta: header.meta,
        layout: header.layout,
        surfaces,
    })
}

fn legacy_fourcc_to_dxgi(fourcc: u32) -> Option<u32> {
    match fourcc {
        FOURCC_DXT1 => Some(71),
        FOURCC_DXT3 => Some(74),
        FOURCC_DXT5 => Some(77),
        FOURCC_ATI1 | FOURCC_BC4U => Some(80),
        FOURCC_BC4S => Some(81),
        FOURCC_ATI2 | FOURCC_BC5U | FOURCC_A2XY => Some(83),
        FOURCC_BC5S => Some(84),
        36 => Some(11),  // D3DFMT_A16B16G16R16
        111 => Some(54), // D3DFMT_R16F
        112 => Some(34), // D3DFMT_G16R16F
        113 => Some(10), // D3DFMT_A16B16G16R16F
        114 => Some(41), // D3DFMT_R32F
        115 => Some(16), // D3DFMT_G32R32F
        116 => Some(2),  // D3DFMT_A32B32G32R32F
        _ => None,
    }
}

fn legacy_bitmasks_to_dxgi(bits: u32, r: u32, g: u32, b: u32, a: u32) -> Option<u32> {
    match bits {
        8 => {
            if r == 0xFF && g == 0 && b == 0 && a == 0 {
                Some(61)
            } else if a == 0xFF && r == 0 && g == 0 && b == 0 {
                Some(65)
            } else {
                None
            }
        }
        16 => {
            if r == 0xFFFF && g == 0 && b == 0 && a == 0 {
                Some(56)
            } else if r == 0xFF && g == 0xFF00 && b == 0 && a == 0 {
                Some(49)
            } else if r == 0x0F00 && g == 0x00F0 && b == 0x000F && a == 0xF000 {
                Some(115)
            } else if r == 0xF800 && g == 0x07E0 && b == 0x001F && a == 0 {
                Some(85)
            } else {
                None
            }
        }
        32 => {
            if r == 0x0000_00FF && g == 0x0000_FF00 && b == 0x00FF_0000 && a == 0xFF00_0000 {
                Some(28)
            } else if r == 0x00FF_0000 && g == 0x0000_FF00 && b == 0x0000_00FF && a == 0xFF00_0000 {
                Some(87)
            } else if r == 0x00FF_0000 && g == 0x0000_FF00 && b == 0x0000_00FF && a == 0 {
                Some(88)
            } else if r == 0x0000_FFFF && g == 0xFFFF_0000 && b == 0 && a == 0 {
                Some(35)
            } else if r == 0x0000_03FF && g == 0x000F_FC00 && b == 0x3FF0_0000 && a == 0xC000_0000 {
                Some(24)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn assemble_dds_dx10(parsed: &ParsedTexture<'_>) -> Vec<u8> {
    let meta = &parsed.meta;
    let pixel_bytes: usize = parsed
        .surfaces
        .iter()
        .flat_map(|elem| elem.iter())
        .map(|s| s.len())
        .sum();
    let mut out = Vec::with_capacity(DDS_HEADER_LEN + DX10_HEADER_LEN + pixel_bytes);

    let mip0_size = u32::try_from(parsed.mip0().map_or(0, <[u8]>::len)).unwrap_or(u32::MAX);
    let dds_flags: u32 = 0x1
        | 0x2
        | 0x4
        | 0x1000
        | if meta.mip_count > 1 { 0x20000 } else { 0 }
        | if meta.is_3d { 0x80_0000 } else { 0 };
    let caps1: u32 = 0x1000 | if meta.mip_count > 1 { 0x40_0008 } else { 0 };
    let caps2: u32 = if meta.is_3d { 0x20_0000 } else { 0 };

    out.extend_from_slice(&MAGIC_DDS);
    out.extend_from_slice(&124u32.to_le_bytes());
    out.extend_from_slice(&dds_flags.to_le_bytes());
    out.extend_from_slice(&meta.height.to_le_bytes());
    out.extend_from_slice(&meta.width.to_le_bytes());
    out.extend_from_slice(&mip0_size.to_le_bytes());
    out.extend_from_slice(&(if meta.is_3d { meta.depth } else { 0 }).to_le_bytes());
    out.extend_from_slice(&meta.mip_count.to_le_bytes());
    out.resize(out.len() + 44, 0); // dwReserved1[11]
    out.extend_from_slice(&32u32.to_le_bytes()); // ddspf.dwSize
    out.extend_from_slice(&DDPF_FOURCC.to_le_bytes());
    out.extend_from_slice(&FOURCC_DX10.to_le_bytes());
    out.resize(out.len() + 20, 0); // RGBBitCount + masks
    out.extend_from_slice(&caps1.to_le_bytes());
    out.extend_from_slice(&caps2.to_le_bytes());
    out.resize(out.len() + 12, 0); // dwCaps3, dwCaps4, dwReserved2

    let res_dim: u32 = if meta.is_3d { 4 } else { 3 };
    out.extend_from_slice(&meta.dxgi_format.to_le_bytes());
    out.extend_from_slice(&res_dim.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&meta.array_size.max(1).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    for elem in &parsed.surfaces {
        for mip in elem {
            out.extend_from_slice(mip);
        }
    }
    out
}

fn alloc_rgba8_surface(width: u32, height: u32) -> Result<(usize, Vec<u8>), FormatError> {
    let pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| FormatError::InvalidData("texture dimensions overflow".to_string()))?;
    let byte_len = pixels
        .checked_mul(4)
        .ok_or_else(|| FormatError::InvalidData("texture RGBA8 buffer overflow".to_string()))?;
    let mut dst = Vec::new();
    dst.try_reserve_exact(byte_len)
        .map_err(|_| FormatError::InvalidData("failed to allocate RGBA8 texture buffer".to_string()))?;
    dst.resize(byte_len, 0);
    Ok((pixels, dst))
}

fn check_src_bytes(
    pixels: usize,
    bpp: usize,
    src_len: usize,
    context: &'static str,
) -> Result<usize, FormatError> {
    let needed = pixels
        .checked_mul(bpp)
        .ok_or_else(|| FormatError::InvalidData("texture surface size overflow".to_string()))?;
    if src_len < needed {
        return Err(FormatError::Truncated {
            context,
            needed,
            available: src_len,
        });
    }
    Ok(needed)
}

fn decode_surface_to_rgba8(
    dxgi: u32,
    width: u32,
    height: u32,
    src: &[u8],
) -> Result<Vec<u8>, FormatError> {
    let pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| FormatError::InvalidData("texture dimensions overflow".to_string()))?;

    match dxgi {
        28..=30 => {
            let needed = check_src_bytes(pixels, 4, src.len(), "RGBA8 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            dst.copy_from_slice(&src[..needed]);
            Ok(dst)
        }
        87 | 88 | 91 => {
            check_src_bytes(pixels, 4, src.len(), "BGRA8 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            let force_opaque = dxgi == 88;
            for i in 0..pixels {
                let s = i * 4;
                dst[s] = src[s + 2];
                dst[s + 1] = src[s + 1];
                dst[s + 2] = src[s];
                dst[s + 3] = if force_opaque { 255 } else { src[s + 3] };
            }
            Ok(dst)
        }
        61 | 63 | 64 | 65 => {
            check_src_bytes(pixels, 1, src.len(), "R8 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            let signed = dxgi == 63 || dxgi == 64;
            for (i, &byte) in src.iter().enumerate().take(pixels) {
                let v = if signed { snorm8_to_u8(byte as i8) } else { byte };
                let d = i * 4;
                if dxgi == 65 {
                    dst[d..d + 4].copy_from_slice(&[255, 255, 255, v]);
                } else {
                    dst[d..d + 4].copy_from_slice(&[v, v, v, 255]);
                }
            }
            Ok(dst)
        }
        49 => {
            check_src_bytes(pixels, 2, src.len(), "R8G8 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let d = i * 4;
                dst[d] = src[i * 2];
                dst[d + 1] = src[i * 2 + 1];
                dst[d + 2] = 0;
                dst[d + 3] = 255;
            }
            Ok(dst)
        }
        56 | 58 | 59 => {
            check_src_bytes(pixels, 2, src.len(), "R16 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let raw = u16::from_le_bytes([src[i * 2], src[i * 2 + 1]]);
                let v = if dxgi == 56 {
                    (raw >> 8) as u8
                } else {
                    snorm16_to_u8(raw as i16)
                };
                dst[i * 4..i * 4 + 4].copy_from_slice(&[v, v, v, 255]);
            }
            Ok(dst)
        }
        35 | 37 => {
            check_src_bytes(pixels, 4, src.len(), "R16G16 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let r = u16::from_le_bytes([src[i * 4], src[i * 4 + 1]]);
                let g = u16::from_le_bytes([src[i * 4 + 2], src[i * 4 + 3]]);
                let (rv, gv) = if dxgi == 35 {
                    ((r >> 8) as u8, (g >> 8) as u8)
                } else {
                    (snorm16_to_u8(r as i16), snorm16_to_u8(g as i16))
                };
                dst[i * 4..i * 4 + 4].copy_from_slice(&[rv, gv, 0, 255]);
            }
            Ok(dst)
        }
        11 | 13 => {
            check_src_bytes(pixels, 8, src.len(), "RGBA16 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                for c in 0..4 {
                    let raw = u16::from_le_bytes([src[i * 8 + c * 2], src[i * 8 + c * 2 + 1]]);
                    dst[i * 4 + c] = if dxgi == 11 {
                        (raw >> 8) as u8
                    } else {
                        snorm16_to_u8(raw as i16)
                    };
                }
            }
            Ok(dst)
        }
        10 => {
            check_src_bytes(pixels, 8, src.len(), "RGBA16F surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                for c in 0..4 {
                    let bits = u16::from_le_bytes([src[i * 8 + c * 2], src[i * 8 + c * 2 + 1]]);
                    dst[i * 4 + c] = f32_to_u8(f16_to_f32(bits));
                }
            }
            Ok(dst)
        }
        34 => {
            check_src_bytes(pixels, 4, src.len(), "RG16F surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let r = f16_to_f32(u16::from_le_bytes([src[i * 4], src[i * 4 + 1]]));
                let g = f16_to_f32(u16::from_le_bytes([src[i * 4 + 2], src[i * 4 + 3]]));
                dst[i * 4..i * 4 + 4].copy_from_slice(&[f32_to_u8(r), f32_to_u8(g), 0, 255]);
            }
            Ok(dst)
        }
        41 => {
            check_src_bytes(pixels, 4, src.len(), "R32F surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let f = f32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().expect("4B"));
                let v = f32_to_u8(f);
                dst[i * 4..i * 4 + 4].copy_from_slice(&[v, v, v, 255]);
            }
            Ok(dst)
        }
        16 => {
            check_src_bytes(pixels, 8, src.len(), "RG32F surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let r = f32::from_le_bytes(src[i * 8..i * 8 + 4].try_into().expect("4B"));
                let g = f32::from_le_bytes(src[i * 8 + 4..i * 8 + 8].try_into().expect("4B"));
                dst[i * 4..i * 4 + 4].copy_from_slice(&[f32_to_u8(r), f32_to_u8(g), 0, 255]);
            }
            Ok(dst)
        }
        6 => {
            check_src_bytes(pixels, 12, src.len(), "RGB32F surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let r = f32::from_le_bytes(src[i * 12..i * 12 + 4].try_into().expect("4B"));
                let g = f32::from_le_bytes(src[i * 12 + 4..i * 12 + 8].try_into().expect("4B"));
                let b = f32::from_le_bytes(src[i * 12 + 8..i * 12 + 12].try_into().expect("4B"));
                dst[i * 4..i * 4 + 4]
                    .copy_from_slice(&[f32_to_u8(r), f32_to_u8(g), f32_to_u8(b), 255]);
            }
            Ok(dst)
        }
        2 => {
            check_src_bytes(pixels, 16, src.len(), "RGBA32F surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                for c in 0..4 {
                    let f = f32::from_le_bytes(
                        src[i * 16 + c * 4..i * 16 + c * 4 + 4]
                            .try_into()
                            .expect("4B"),
                    );
                    dst[i * 4 + c] = f32_to_u8(f);
                }
            }
            Ok(dst)
        }
        24 => {
            check_src_bytes(pixels, 4, src.len(), "R10G10B10A2 surface")?;
            let (_, mut dst) = alloc_rgba8_surface(width, height)?;
            for i in 0..pixels {
                let w = u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().expect("4B"));
                let r = (((w & 0x3FF) * 255 + 511) / 1023) as u8;
                let g = ((((w >> 10) & 0x3FF) * 255 + 511) / 1023) as u8;
                let b = ((((w >> 20) & 0x3FF) * 255 + 511) / 1023) as u8;
                let a = ((((w >> 30) & 0x3) * 255 + 1) / 3) as u8;
                dst[i * 4..i * 4 + 4].copy_from_slice(&[r, g, b, a]);
            }
            Ok(dst)
        }
        71 | 72 => decode_blocks(width, height, src, 8, decode_bc1_block),
        74 | 75 => decode_blocks(width, height, src, 16, decode_bc2_block),
        77 | 78 => decode_blocks(width, height, src, 16, decode_bc3_block),
        80 => decode_blocks(width, height, src, 8, decode_bc4_unorm_block),
        81 => decode_blocks(width, height, src, 8, decode_bc4_snorm_block),
        83 => decode_blocks(width, height, src, 16, decode_bc5_unorm_block),
        84 => decode_blocks(width, height, src, 16, decode_bc5_snorm_block),
        98 | 99 => decode_blocks(width, height, src, 16, decode_bc7_block),
        _ => Err(FormatError::UnsupportedFormat(format!(
            "RGBA8 preview decoding not supported for DXGI format {dxgi}"
        ))),
    }
}

fn decode_blocks(
    width: u32,
    height: u32,
    src: &[u8],
    block_bytes: usize,
    decode_block: fn(&[u8], &mut [[u8; 4]; 16]),
) -> Result<Vec<u8>, FormatError> {
    let bx_count = width.div_ceil(4) as usize;
    let by_count = height.div_ceil(4) as usize;
    let needed = bx_count
        .checked_mul(by_count)
        .and_then(|n| n.checked_mul(block_bytes))
        .ok_or_else(|| FormatError::InvalidData("BC surface dimensions overflow".to_string()))?;
    if src.len() < needed {
        return Err(FormatError::Truncated {
            context: "BC compressed surface",
            needed,
            available: src.len(),
        });
    }
    let (_, mut dst) = alloc_rgba8_surface(width, height)?;
    let w = width as usize;
    let h = height as usize;
    let mut block_px = [[0u8; 4]; 16];
    for by in 0..by_count {
        for bx in 0..bx_count {
            let off = (by * bx_count + bx) * block_bytes;
            decode_block(&src[off..off + block_bytes], &mut block_px);
            for py in 0..4 {
                let y = by * 4 + py;
                if y >= h {
                    break;
                }
                for px in 0..4 {
                    let x = bx * 4 + px;
                    if x >= w {
                        break;
                    }
                    let dst_off = (y * w + x) * 4;
                    dst[dst_off..dst_off + 4].copy_from_slice(&block_px[py * 4 + px]);
                }
            }
        }
    }
    Ok(dst)
}

fn rgb565_to_rgb8(c: u16) -> [u8; 3] {
    let r5 = ((c >> 11) & 0x1F) as u8;
    let g6 = ((c >> 5) & 0x3F) as u8;
    let b5 = (c & 0x1F) as u8;
    [
        (r5 << 3) | (r5 >> 2),
        (g6 << 2) | (g6 >> 4),
        (b5 << 3) | (b5 >> 2),
    ]
}

fn decode_bc1_colors(block: &[u8], opaque_only: bool) -> [[u8; 4]; 4] {
    let c0 = u16::from_le_bytes([block[0], block[1]]);
    let c1 = u16::from_le_bytes([block[2], block[3]]);
    let [r0, g0, b0] = rgb565_to_rgb8(c0);
    let [r1, g1, b1] = rgb565_to_rgb8(c1);

    let mut lut = [[0u8; 4]; 4];
    lut[0] = [r0, g0, b0, 255];
    lut[1] = [r1, g1, b1, 255];
    if opaque_only || c0 > c1 {
        lut[2] = [
            ((2 * r0 as u16 + r1 as u16 + 1) / 3) as u8,
            ((2 * g0 as u16 + g1 as u16 + 1) / 3) as u8,
            ((2 * b0 as u16 + b1 as u16 + 1) / 3) as u8,
            255,
        ];
        lut[3] = [
            ((r0 as u16 + 2 * r1 as u16 + 1) / 3) as u8,
            ((g0 as u16 + 2 * g1 as u16 + 1) / 3) as u8,
            ((b0 as u16 + 2 * b1 as u16 + 1) / 3) as u8,
            255,
        ];
    } else {
        lut[2] = [
            ((r0 as u16 + r1 as u16) / 2) as u8,
            ((g0 as u16 + g1 as u16) / 2) as u8,
            ((b0 as u16 + b1 as u16) / 2) as u8,
            255,
        ];
        lut[3] = [0, 0, 0, 0];
    }
    lut
}

fn decode_bc1_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let lut = decode_bc1_colors(block, false);
    let bits = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
    for (i, px) in out.iter_mut().enumerate() {
        *px = lut[((bits >> (i * 2)) & 3) as usize];
    }
}

fn decode_bc2_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let lut = decode_bc1_colors(&block[8..16], true);
    let cbits = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    let abits = u64::from_le_bytes(block[0..8].try_into().expect("8B"));
    for (i, px) in out.iter_mut().enumerate() {
        let mut c = lut[((cbits >> (i * 2)) & 3) as usize];
        let a4 = ((abits >> (i * 4)) & 0xF) as u8;
        c[3] = (a4 << 4) | a4;
        *px = c;
    }
}

fn decode_bc4_unorm_channel(block: &[u8]) -> [u8; 16] {
    let a0 = block[0] as u16;
    let a1 = block[1] as u16;
    let mut lut = [0u8; 8];
    lut[0] = a0 as u8;
    lut[1] = a1 as u8;
    if a0 > a1 {
        for i in 1..=6u16 {
            lut[(i + 1) as usize] = (((7 - i) * a0 + i * a1 + 3) / 7) as u8;
        }
    } else {
        for i in 1..=4u16 {
            lut[(i + 1) as usize] = (((5 - i) * a0 + i * a1 + 2) / 5) as u8;
        }
        lut[6] = 0;
        lut[7] = 255;
    }
    let mut idx_bits = 0u64;
    for i in 0..6 {
        idx_bits |= (block[2 + i] as u64) << (i * 8);
    }
    let mut out = [0u8; 16];
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = lut[((idx_bits >> (i * 3)) & 7) as usize];
    }
    out
}

fn decode_bc4_snorm_channel(block: &[u8]) -> [u8; 16] {
    let mut a0 = block[0] as i8 as i32;
    let mut a1 = block[1] as i8 as i32;
    if a0 == -128 {
        a0 = -127;
    }
    if a1 == -128 {
        a1 = -127;
    }
    let mut lut = [0i32; 8];
    lut[0] = a0;
    lut[1] = a1;
    if a0 > a1 {
        for i in 1..=6i32 {
            lut[(i + 1) as usize] = ((7 - i) * a0 + i * a1) / 7;
        }
    } else {
        for i in 1..=4i32 {
            lut[(i + 1) as usize] = ((5 - i) * a0 + i * a1) / 5;
        }
        lut[6] = -127;
        lut[7] = 127;
    }
    let mut idx_bits = 0u64;
    for i in 0..6 {
        idx_bits |= (block[2 + i] as u64) << (i * 8);
    }
    let mut out = [0u8; 16];
    for (i, dst) in out.iter_mut().enumerate() {
        let s = lut[((idx_bits >> (i * 3)) & 7) as usize];
        *dst = snorm8_to_u8(s.clamp(-127, 127) as i8);
    }
    out
}

fn decode_bc3_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let alphas = decode_bc4_unorm_channel(&block[0..8]);
    let lut = decode_bc1_colors(&block[8..16], true);
    let cbits = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    for (i, px) in out.iter_mut().enumerate() {
        let mut c = lut[((cbits >> (i * 2)) & 3) as usize];
        c[3] = alphas[i];
        *px = c;
    }
}

fn decode_bc4_unorm_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let r = decode_bc4_unorm_channel(block);
    for (i, px) in out.iter_mut().enumerate() {
        *px = [r[i], r[i], r[i], 255];
    }
}

fn decode_bc4_snorm_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let r = decode_bc4_snorm_channel(block);
    for (i, px) in out.iter_mut().enumerate() {
        *px = [r[i], r[i], r[i], 255];
    }
}

fn decode_bc5_unorm_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let r = decode_bc4_unorm_channel(&block[0..8]);
    let g = decode_bc4_unorm_channel(&block[8..16]);
    for (i, px) in out.iter_mut().enumerate() {
        *px = [r[i], g[i], 0, 255];
    }
}

fn decode_bc5_snorm_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let r = decode_bc4_snorm_channel(&block[0..8]);
    let g = decode_bc4_snorm_channel(&block[8..16]);
    for (i, px) in out.iter_mut().enumerate() {
        *px = [r[i], g[i], 0, 255];
    }
}

struct Bc7ModeInfo {
    subsets: usize,
    partition_bits: u32,
    rotation_bits: u32,
    index_sel_bits: u32,
    color_bits: u32,
    alpha_bits: u32,
    endpoint_pbits: bool,
    shared_pbits: bool,
    index_bits: u32,
    index_bits_2: u32,
}

const BC7_MODES: [Bc7ModeInfo; 8] = [
    Bc7ModeInfo { subsets: 3, partition_bits: 4, rotation_bits: 0, index_sel_bits: 0, color_bits: 4, alpha_bits: 0, endpoint_pbits: true,  shared_pbits: false, index_bits: 3, index_bits_2: 0 },
    Bc7ModeInfo { subsets: 2, partition_bits: 6, rotation_bits: 0, index_sel_bits: 0, color_bits: 6, alpha_bits: 0, endpoint_pbits: false, shared_pbits: true,  index_bits: 3, index_bits_2: 0 },
    Bc7ModeInfo { subsets: 3, partition_bits: 6, rotation_bits: 0, index_sel_bits: 0, color_bits: 5, alpha_bits: 0, endpoint_pbits: false, shared_pbits: false, index_bits: 2, index_bits_2: 0 },
    Bc7ModeInfo { subsets: 2, partition_bits: 6, rotation_bits: 0, index_sel_bits: 0, color_bits: 7, alpha_bits: 0, endpoint_pbits: true,  shared_pbits: false, index_bits: 2, index_bits_2: 0 },
    Bc7ModeInfo { subsets: 1, partition_bits: 0, rotation_bits: 2, index_sel_bits: 1, color_bits: 5, alpha_bits: 6, endpoint_pbits: false, shared_pbits: false, index_bits: 2, index_bits_2: 3 },
    Bc7ModeInfo { subsets: 1, partition_bits: 0, rotation_bits: 2, index_sel_bits: 0, color_bits: 7, alpha_bits: 8, endpoint_pbits: false, shared_pbits: false, index_bits: 2, index_bits_2: 2 },
    Bc7ModeInfo { subsets: 1, partition_bits: 0, rotation_bits: 0, index_sel_bits: 0, color_bits: 7, alpha_bits: 7, endpoint_pbits: true,  shared_pbits: false, index_bits: 4, index_bits_2: 0 },
    Bc7ModeInfo { subsets: 2, partition_bits: 6, rotation_bits: 0, index_sel_bits: 0, color_bits: 5, alpha_bits: 5, endpoint_pbits: true,  shared_pbits: false, index_bits: 2, index_bits_2: 0 },
];

const BC7_WEIGHTS_2: [u16; 4] = [0, 21, 43, 64];
const BC7_WEIGHTS_3: [u16; 8] = [0, 9, 18, 27, 37, 46, 55, 64];
const BC7_WEIGHTS_4: [u16; 16] = [0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64];

const BC7_P2: [u16; 64] = [
    0xCCCC, 0x8888, 0xEEEE, 0xECC8, 0xC880, 0xFEEC, 0xFEC8, 0xEC80,
    0xC800, 0xFFEC, 0xFE80, 0xE800, 0xFFE8, 0xFF00, 0xFFF0, 0xF000,
    0xF710, 0x008E, 0x7100, 0x08CE, 0x008C, 0x7310, 0x3100, 0x8CCE,
    0x088C, 0x3110, 0x6666, 0x366C, 0x17E8, 0x0FF0, 0x718E, 0x399C,
    0xAAAA, 0xF0F0, 0x5A5A, 0x33CC, 0x3C3C, 0x55AA, 0x9696, 0xA55A,
    0x73CE, 0x13C8, 0x324C, 0x3BDC, 0x6996, 0xC33C, 0x9966, 0x0660,
    0x0272, 0x04E4, 0x4E40, 0x2720, 0xC936, 0x936C, 0x39C6, 0x639C,
    0x9336, 0x9CC6, 0x817E, 0xE718, 0xCCF0, 0x0FCC, 0x7744, 0xEE22,
];

const BC7_A2: [u8; 64] = [
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15,  2,  8,  2,  2,  8,  8, 15,  2,  8,  2,  2,  8,  8,  2,  2,
    15, 15,  6,  8,  2,  8, 15, 15,  2,  8,  2,  2,  2, 15, 15,  6,
     6,  2,  6,  8, 15, 15,  2,  2, 15, 15, 15, 15, 15,  2,  2, 15,
];

const BC7_P3: [u32; 64] = [
    0xAA685050, 0x6A5A5040, 0x5A5A4200, 0x5450A0A8, 0xA5A50000, 0xA0A05050, 0x5555A0A0, 0x5A5A5050,
    0xAA550000, 0xAA555500, 0xAAAA5500, 0x90909090, 0x94949494, 0xA4A4A4A4, 0xA9A59450, 0x2A0A4250,
    0xA5945040, 0x0A425054, 0xA5A5A500, 0x55A0A0A0, 0xA8A85454, 0x6A6A4040, 0xA4A45000, 0x1A1A0500,
    0x0050A4A4, 0xAAA59090, 0x14696914, 0x69691400, 0xA08585A0, 0xAA821414, 0x50A4A450, 0x6A5A0200,
    0xA9A58000, 0x5090A0A8, 0xA8A09050, 0x24242424, 0x00AA5500, 0x24924924, 0x24499224, 0x50A50A50,
    0x500AA550, 0xAAAA4444, 0x66660000, 0xA5A0A5A0, 0x50A050A0, 0x69286928, 0x44AAAA44, 0x66666600,
    0xAA444444, 0x54A854A8, 0x95809580, 0x96969600, 0xA85454A8, 0x80959580, 0xAA141414, 0x96960000,
    0xAAAA1414, 0xA05050A0, 0xA0A5A5A0, 0x96000000, 0x40804080, 0xA9A8A9A8, 0xAAAAAA44, 0x2A4A5254,
];

const BC7_A3A: [u8; 64] = [
     3,  3, 15, 15,  8,  3, 15, 15,  8,  8,  6,  6,  6,  5,  3,  3,
     3,  3,  8, 15,  3,  3,  6, 10,  5,  8,  8,  6,  8,  5, 15, 15,
     8, 15,  3,  5,  6, 10,  8, 15, 15,  3, 15,  5, 15, 15, 15, 15,
     3, 15,  5,  5,  5,  8,  5, 10,  5, 10,  8, 13, 15, 12,  3,  3,
];

const BC7_A3B: [u8; 64] = [
    15,  8,  8,  3, 15, 15,  3,  8, 15, 15, 15, 15, 15, 15, 15,  8,
    15,  8, 15,  3, 15,  8, 15,  8,  3, 15,  6, 10, 15, 15, 10,  8,
    15,  3, 15, 10, 10,  8,  9, 10,  6, 15,  8, 15,  3,  6,  6,  8,
    15,  3, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,  3, 15, 15,  8,
];

struct BitReader128 {
    bits: u128,
    pos: u32,
}

impl BitReader128 {
    fn new(block: &[u8], start_bit: u32) -> Self {
        Self {
            bits: u128::from_le_bytes(block[..16].try_into().expect("16B")),
            pos: start_bit,
        }
    }

    fn read(&mut self, count: u32) -> u8 {
        if count == 0 {
            return 0;
        }
        let mask = (1u128 << count) - 1;
        let val = ((self.bits >> self.pos) & mask) as u8;
        self.pos += count;
        val
    }
}

fn bc7_unquantize(val: u8, prec: u32) -> u8 {
    if prec >= 8 {
        val
    } else {
        (val << (8 - prec)) | (val >> (2 * prec - 8))
    }
}

fn bc7_interp(e0: u8, e1: u8, idx: usize, bits: u32) -> u8 {
    let w = match bits {
        2 => BC7_WEIGHTS_2[idx],
        3 => BC7_WEIGHTS_3[idx],
        _ => BC7_WEIGHTS_4[idx],
    };
    (((64 - w) * (e0 as u16) + w * (e1 as u16) + 32) >> 6) as u8
}

fn decode_bc7_block(block: &[u8], out: &mut [[u8; 4]; 16]) {
    let mode = block[0].trailing_zeros() as usize;
    if mode >= 8 {
        *out = [[0, 0, 0, 0]; 16];
        return;
    }
    let info = &BC7_MODES[mode];
    let mut br = BitReader128::new(block, (mode as u32) + 1);

    let partition = br.read(info.partition_bits) as usize;
    let rotation = br.read(info.rotation_bits);
    let index_sel = br.read(info.index_sel_bits);

    let ep_count = info.subsets * 2;
    let mut ep = [[255u8; 4]; 6];
    for ch in 0..3 {
        for slot in ep.iter_mut().take(ep_count) {
            slot[ch] = br.read(info.color_bits);
        }
    }
    if info.alpha_bits > 0 {
        for slot in ep.iter_mut().take(ep_count) {
            slot[3] = br.read(info.alpha_bits);
        }
    }

    let pbit_extra = u32::from(info.endpoint_pbits || info.shared_pbits);
    if info.endpoint_pbits {
        for slot in ep.iter_mut().take(ep_count) {
            let p = br.read(1);
            for ch in slot.iter_mut().take(3) {
                *ch = (*ch << 1) | p;
            }
            if info.alpha_bits > 0 {
                slot[3] = (slot[3] << 1) | p;
            }
        }
    } else if info.shared_pbits {
        for s in 0..info.subsets {
            let p = br.read(1);
            for k in 0..2 {
                let slot = &mut ep[s * 2 + k];
                for ch in slot.iter_mut().take(3) {
                    *ch = (*ch << 1) | p;
                }
            }
        }
    }

    let c_prec = info.color_bits + pbit_extra;
    let a_prec = info.alpha_bits + pbit_extra;
    for slot in ep.iter_mut().take(ep_count) {
        for ch in slot.iter_mut().take(3) {
            *ch = bc7_unquantize(*ch, c_prec);
        }
        if info.alpha_bits > 0 {
            slot[3] = bc7_unquantize(slot[3], a_prec);
        } else {
            slot[3] = 255;
        }
    }

    let mut subsets = [0usize; 16];
    let mut anchors = [0usize; 3];
    if info.subsets == 2 {
        let mask = BC7_P2[partition];
        for (i, s) in subsets.iter_mut().enumerate() {
            *s = ((mask >> i) & 1) as usize;
        }
        anchors[1] = BC7_A2[partition] as usize;
    } else if info.subsets == 3 {
        let mask = BC7_P3[partition];
        for (i, s) in subsets.iter_mut().enumerate() {
            *s = ((mask >> (i * 2)) & 3) as usize;
        }
        anchors[1] = BC7_A3A[partition] as usize;
        anchors[2] = BC7_A3B[partition] as usize;
    }

    let mut idx1 = [0usize; 16];
    for (i, slot) in idx1.iter_mut().enumerate() {
        let is_anchor = i == 0 || (info.subsets >= 2 && i == anchors[1]) || (info.subsets == 3 && i == anchors[2]);
        let nbits = if is_anchor {
            info.index_bits - 1
        } else {
            info.index_bits
        };
        *slot = br.read(nbits) as usize;
    }

    let mut idx2 = [0usize; 16];
    if info.index_bits_2 > 0 {
        for (i, slot) in idx2.iter_mut().enumerate() {
            let nbits = if i == 0 {
                info.index_bits_2 - 1
            } else {
                info.index_bits_2
            };
            *slot = br.read(nbits) as usize;
        }
    }

    for i in 0..16 {
        let s = subsets[i];
        let e0 = ep[s * 2];
        let e1 = ep[s * 2 + 1];
        let (c_idx, c_bits, a_idx, a_bits) = if info.index_bits_2 == 0 {
            (idx1[i], info.index_bits, idx1[i], info.index_bits)
        } else if index_sel == 0 {
            (idx1[i], info.index_bits, idx2[i], info.index_bits_2)
        } else {
            (idx2[i], info.index_bits_2, idx1[i], info.index_bits)
        };
        let mut r = bc7_interp(e0[0], e1[0], c_idx, c_bits);
        let mut g = bc7_interp(e0[1], e1[1], c_idx, c_bits);
        let mut b = bc7_interp(e0[2], e1[2], c_idx, c_bits);
        let mut a = if info.alpha_bits > 0 {
            bc7_interp(e0[3], e1[3], a_idx, a_bits)
        } else {
            255
        };
        match rotation {
            1 => std::mem::swap(&mut a, &mut r),
            2 => std::mem::swap(&mut a, &mut g),
            3 => std::mem::swap(&mut a, &mut b),
            _ => {}
        }
        out[i] = [r, g, b, a];
    }
}

fn snorm8_to_u8(v: i8) -> u8 {
    let f = (v as f32 / 127.0).clamp(-1.0, 1.0);
    ((f * 0.5 + 0.5) * 255.0).round() as u8
}

fn snorm16_to_u8(v: i16) -> u8 {
    let f = (v as f32 / 32767.0).clamp(-1.0, 1.0);
    ((f * 0.5 + 0.5) * 255.0).round() as u8
}

fn f32_to_u8(v: f32) -> u8 {
    if !v.is_finite() {
        return 0;
    }
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

fn f16_to_f32(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = ((bits >> 10) & 0x1F) as u32;
    let frac = (bits & 0x03FF) as u32;
    if exp == 0 {
        if frac == 0 {
            return f32::from_bits(sign);
        }
        let mut e = 127 - 14;
        let mut f = frac;
        while (f & 0x0400) == 0 {
            f <<= 1;
            e -= 1;
        }
        f &= 0x03FF;
        return f32::from_bits(sign | (e << 23) | (f << 13));
    }
    if exp == 31 {
        return f32::from_bits(sign | 0x7F80_0000 | (frac << 13));
    }
    f32::from_bits(sign | ((exp + 112) << 23) | (frac << 13))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_synthetic_rgba8_and_channel_stats() {
        let mut dds = vec![0u8; DDS_HEADER_LEN + DX10_HEADER_LEN + 16];
        dds[0..4].copy_from_slice(&MAGIC_DDS);
        dds[4..8].copy_from_slice(&124u32.to_le_bytes());
        dds[12..16].copy_from_slice(&2u32.to_le_bytes());
        dds[16..20].copy_from_slice(&2u32.to_le_bytes());
        dds[28..32].copy_from_slice(&1u32.to_le_bytes());
        dds[76..80].copy_from_slice(&32u32.to_le_bytes());
        dds[80..84].copy_from_slice(&DDPF_FOURCC.to_le_bytes());
        dds[84..88].copy_from_slice(&FOURCC_DX10.to_le_bytes());
        dds[128..132].copy_from_slice(&28u32.to_le_bytes()); // R8G8B8A8_UNORM
        dds[132..136].copy_from_slice(&3u32.to_le_bytes());
        dds[140..144].copy_from_slice(&1u32.to_le_bytes());
        let px: [u8; 16] = [
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 0, 0, 255, 255, 255, 255,
        ];
        dds[148..164].copy_from_slice(&px);

        let img = decode_rgba8(&dds).expect("decode synthetic RGBA8");
        assert_eq!(img.width(), 2);
        assert_eq!(img.height(), 2);
        assert_eq!(img.rgba(), &px);
        let stats = img.channel_stats();
        assert!((stats.r_nonzero_ratio() - 0.5).abs() < 1e-6);
        assert!((stats.g_nonzero_ratio() - 0.5).abs() < 1e-6);
        assert!((stats.b_nonzero_ratio() - 0.25).abs() < 1e-6);
        assert!((stats.a_nonzero_ratio() - 0.75).abs() < 1e-6);

        let png = encode_png_rgba8(&img).expect("encode png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn decode_bc7_8bit_precision_modes_do_not_overflow() {
        for mode_bit in [1u8 << 3, 1u8 << 5, 1u8 << 6] {
            let mut block = [0xFFu8; 16];
            block[0] = mode_bit;
            let mut out = [[0u8; 4]; 16];
            decode_bc7_block(&block, &mut out);
        }
    }
}
