//! Snowdrop asset binary decoders and exporters (textures, models and materials).

pub mod material;
pub mod model;
pub mod texture;

use serde::Serialize;
use thiserror::Error;

pub use material::{
    inspect_material, parse_binary_values, BinaryValueFormat, BinaryValueNode, MaterialInfo,
    MaterialTextureBinding,
};
pub use model::{
    export_gltf_embedded, export_obj, export_skeleton_json, inspect_model, parse_model, BoneInfo,
    BoneTransform, BoundingBox3, DecodedMesh, DecodedModel, LodSummary, MeshMetadata,
    ModelMetadata, UvBounds,
};
pub use texture::{
    convert_to_dds, decode_rgba8, encode_png_rgba8, export_png_preview, inspect_texture,
    inspect_texture_header, DecodedImage, RgbaChannelStats, TextureContainerKind, TextureMetadata,
};

/// Errors produced while parsing or exporting decoded Snowdrop assets.
#[derive(Debug, Error)]
pub enum FormatError {
    #[error("invalid magic bytes: expected {expected}, got {actual}")]
    InvalidMagic {
        expected: &'static str,
        actual: String,
    },
    #[error("truncated {context}: need {needed} bytes, got {available}")]
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    #[error("unsupported {format} version: {version}")]
    UnsupportedVersion { format: &'static str, version: u32 },
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("invalid asset data: {0}")]
    InvalidData(String),
    #[error("PNG encoding failed: {0}")]
    PngEncode(String),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// High-level asset container classification detected from payload magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedAssetFormat {
    Texture,
    Model,
    Material,
    Text,
    Binary,
}

/// Classifies raw Snowdrop asset bytes from magic headers or UTF-8 heuristics.
pub fn detect_format(data: &[u8]) -> DetectedAssetFormat {
    if data.len() >= 4 {
        let head = &data[..4];
        if head == b"STF\x02" || head == b"DDS " {
            return DetectedAssetFormat::Texture;
        }
        if head == b"\xffBV2" || head == b"\xffBVM" {
            return DetectedAssetFormat::Material;
        }
        if &data[..3] == b"MMB" {
            return DetectedAssetFormat::Model;
        }
    }
    if data.len() >= 0x24 && &data[0x20..0x24] == b"DDS " {
        return DetectedAssetFormat::Texture;
    }
    if looks_like_text(data) {
        return DetectedAssetFormat::Text;
    }
    DetectedAssetFormat::Binary
}

fn looks_like_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let sample = &data[..data.len().min(4096)];
    let Ok(text) = std::str::from_utf8(sample) else {
        return false;
    };
    !text
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')))
}

pub(crate) fn hex_preview(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
