//! Snowdrop binary value (`\xffBV2` / `\xffBVM`) and `.mmaterial` parser.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{hex_preview, FormatError};

const MAGIC_BV2: [u8; 4] = *b"\xffBV2";
const MAGIC_BVM: [u8; 4] = *b"\xffBVM";
const BV2_SUPPORTED_VERSION: u32 = 4;
const MAX_MATERIALIZED_NODES: usize = 1_000_000;
const MAX_MATERIALIZED_BYTES: usize = 64 * 1024 * 1024;
const MAX_NESTING_DEPTH: usize = 64;
const NODE_BASE_BYTES: usize = std::mem::size_of::<BinaryValueNode>();

#[derive(Default)]
struct MaterializeBudget {
    nodes: usize,
    bytes: usize,
}

impl MaterializeBudget {
    fn charge(&mut self, nodes: usize, bytes: usize) -> Result<(), FormatError> {
        self.nodes = self.nodes.saturating_add(nodes);
        self.bytes = self.bytes.saturating_add(bytes);
        if self.nodes > MAX_MATERIALIZED_NODES {
            return Err(FormatError::InvalidData(
                "binary value node budget exceeded".to_string(),
            ));
        }
        if self.bytes > MAX_MATERIALIZED_BYTES {
            return Err(FormatError::InvalidData(
                "binary value memory budget exceeded".to_string(),
            ));
        }
        Ok(())
    }
}

struct Bv2NodeEntry {
    node: BinaryValueNode,
    nodes: usize,
    bytes: usize,
    depth: usize,
}

/// Binary values container variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryValueFormat {
    Bv2,
    Bvm,
}

/// Decoded node in a Snowdrop `\xffBV2` or `\xffBVM` value tree.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum BinaryValueNode {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    U32Pair([u32; 2]),
    Vec2([f32; 2]),
    Vec3([f32; 3]),
    Vec4([f32; 4]),
    Ivec4([i32; 4]),
    Array(Vec<BinaryValueNode>),
    Map(BTreeMap<String, BinaryValueNode>),
}

impl BinaryValueNode {
    /// Returns string contents when this node is a `String`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns map entries when this node is a `Map`.
    pub fn as_map(&self) -> Option<&BTreeMap<String, BinaryValueNode>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    /// Returns slice items when this node is an `Array`.
    pub fn as_array(&self) -> Option<&[BinaryValueNode]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Looks up a child node by string key when this node is a `Map`.
    pub fn get(&self, key: &str) -> Option<&BinaryValueNode> {
        self.as_map().and_then(|map| map.get(key))
    }

    fn to_map_key(&self) -> String {
        match self {
            Self::String(s) => s.clone(),
            Self::Int(v) => v.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Float(f) => f.to_string(),
            Self::U32Pair([a, b]) => format!("{a:08x}:{b:08x}"),
            _ => "<non-scalar>".to_string(),
        }
    }
}

/// Texture binding entry extracted from a `.mmaterial` `"textures"` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MaterialTextureBinding {
    name: String,
    path: String,
    slot: String,
}

impl MaterialTextureBinding {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn slot(&self) -> &str {
        &self.slot
    }
}

/// High-level material metadata decoded from a `.mmaterial` payload.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MaterialInfo {
    format: BinaryValueFormat,
    version: Option<u32>,
    parent: Option<String>,
    shader_file: Option<String>,
    textures: Vec<MaterialTextureBinding>,
    properties: BTreeMap<String, BinaryValueNode>,
    root: BinaryValueNode,
}

impl MaterialInfo {
    pub fn format(&self) -> BinaryValueFormat {
        self.format
    }

    pub fn version(&self) -> Option<u32> {
        self.version
    }

    pub fn parent(&self) -> Option<&str> {
        self.parent.as_deref()
    }

    pub fn shader_file(&self) -> Option<&str> {
        self.shader_file.as_deref()
    }

    pub fn textures(&self) -> &[MaterialTextureBinding] {
        &self.textures
    }

    pub fn properties(&self) -> &BTreeMap<String, BinaryValueNode> {
        &self.properties
    }

    pub fn root(&self) -> &BinaryValueNode {
        &self.root
    }
}

/// Parses raw `\xffBV2` or `\xffBVM` bytes into its format tag, optional version and root node.
pub fn parse_binary_values(
    data: &[u8],
) -> Result<(BinaryValueFormat, Option<u32>, BinaryValueNode), FormatError> {
    if data.len() < 4 {
        return Err(FormatError::Truncated {
            context: "binary values magic",
            needed: 4,
            available: data.len(),
        });
    }
    let magic = &data[..4];
    if magic == MAGIC_BV2 {
        let (version, root) = parse_bv2(data)?;
        Ok((BinaryValueFormat::Bv2, Some(version), root))
    } else if magic == MAGIC_BVM {
        let root = parse_bvm(data)?;
        Ok((BinaryValueFormat::Bvm, None, root))
    } else {
        Err(FormatError::InvalidMagic {
            expected: "\\xffBV2 or \\xffBVM",
            actual: hex_preview(magic),
        })
    }
}

/// Parses a Snowdrop `.mmaterial` asset and extracts parent inheritance, texture bindings and properties.
pub fn inspect_material(data: &[u8]) -> Result<MaterialInfo, FormatError> {
    let (format, version, root) = parse_binary_values(data)?;
    let parent = root
        .get("Parent")
        .or_else(|| root.get("parent"))
        .and_then(BinaryValueNode::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let shader_file = root
        .get("shaderFile")
        .and_then(BinaryValueNode::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let textures = extract_texture_bindings(&root);
    let properties = match &root {
        BinaryValueNode::Map(map) => map.clone(),
        _ => BTreeMap::new(),
    };

    Ok(MaterialInfo {
        format,
        version,
        parent,
        shader_file,
        textures,
        properties,
        root,
    })
}

fn extract_texture_bindings(root: &BinaryValueNode) -> Vec<MaterialTextureBinding> {
    let Some(tex_node) = root.get("textures") else {
        return Vec::new();
    };
    let items: &[BinaryValueNode] = match tex_node {
        BinaryValueNode::Array(arr) => arr.as_slice(),
        BinaryValueNode::Map(map) => match map.get("_array").and_then(BinaryValueNode::as_array) {
            Some(arr) => arr,
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let Some(name) = item.get("name").and_then(BinaryValueNode::as_str) else {
            continue;
        };
        let Some(path) = item.get("value").and_then(BinaryValueNode::as_str) else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        out.push(MaterialTextureBinding {
            name: name.to_string(),
            path: path.to_string(),
            slot: classify_texture_slot(name).to_string(),
        });
    }
    out
}

fn classify_texture_slot(name: &str) -> &'static str {
    if name.starts_with("Base Normal") {
        "normal"
    } else if name.starts_with("Color") || name.starts_with("L1 Color") {
        "albedo"
    } else {
        let lower = name.to_ascii_lowercase();
        if lower.contains("normal") {
            "normal"
        } else if lower.contains("rough") {
            "roughness"
        } else if lower.contains("metal") {
            "metallic"
        } else if lower.contains("mask") {
            "mask"
        } else if lower.contains("emissive") || lower.contains("glow") {
            "emissive"
        } else if lower.contains("albedo") || lower.contains("diffuse") || lower.contains("color") {
            "albedo"
        } else {
            "other"
        }
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self, ctx: &'static str) -> Result<u8, FormatError> {
        if self.pos >= self.data.len() {
            return Err(FormatError::Truncated {
                context: ctx,
                needed: 1,
                available: 0,
            });
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, n: usize, ctx: &'static str) -> Result<&'a [u8], FormatError> {
        if self.remaining() < n {
            return Err(FormatError::Truncated {
                context: ctx,
                needed: n,
                available: self.remaining(),
            });
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u32_le(&mut self, ctx: &'static str) -> Result<u32, FormatError> {
        let b = self.read_exact(4, ctx)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_f32_le(&mut self, ctx: &'static str) -> Result<f32, FormatError> {
        Ok(f32::from_bits(self.read_u32_le(ctx)?))
    }

    fn read_bv2_uvarint(&mut self, ctx: &'static str) -> Result<u32, FormatError> {
        let b0 = self.read_u8(ctx)?;
        match b0 & 3 {
            0 => Ok((b0 >> 2) as u32),
            1 => {
                let b1 = self.read_u8(ctx)?;
                Ok((((b1 as u32) << 8) | (b0 as u32)) >> 2)
            }
            2 => {
                let rest = self.read_exact(3, ctx)?;
                let raw = u32::from_le_bytes([b0, rest[0], rest[1], rest[2]]);
                Ok(raw >> 2)
            }
            _ => self.read_u32_le(ctx),
        }
    }

    fn read_bv2_svarint(&mut self, ctx: &'static str) -> Result<i32, FormatError> {
        let b0 = self.read_u8(ctx)?;
        match b0 & 3 {
            0 => Ok(((b0 as i8) >> 2) as i32),
            1 => {
                let b1 = self.read_u8(ctx)?;
                let raw = i16::from_le_bytes([b0, b1]);
                Ok((raw >> 2) as i32)
            }
            2 => {
                let rest = self.read_exact(3, ctx)?;
                let raw = i32::from_le_bytes([b0, rest[0], rest[1], rest[2]]);
                Ok(raw >> 2)
            }
            _ => {
                let rest = self.read_exact(4, ctx)?;
                Ok(i32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]))
            }
        }
    }

    fn read_bvm_uvarint(&mut self, ctx: &'static str) -> Result<u32, FormatError> {
        let b0 = self.read_u8(ctx)?;
        match b0 >> 6 {
            0 => Ok((b0 & 0x3F) as u32),
            1 => {
                let b1 = self.read_u8(ctx)?;
                Ok(((b1 as u32) << 6) | ((b0 & 0x3F) as u32))
            }
            2 => {
                let rest = self.read_exact(3, ctx)?;
                Ok(((b0 & 0x3F) as u32)
                    | ((rest[0] as u32) << 6)
                    | ((rest[1] as u32) << 14)
                    | ((rest[2] as u32) << 22))
            }
            _ => self.read_u32_le(ctx),
        }
    }

    fn read_bvm_svarint(&mut self, ctx: &'static str) -> Result<i32, FormatError> {
        let raw = self.read_bvm_uvarint(ctx)?;
        Ok(raw as i32)
    }
}

fn parse_bv2(data: &[u8]) -> Result<(u32, BinaryValueNode), FormatError> {
    let mut cur = Cursor::new(data, 4);
    let version = cur.read_bv2_uvarint("BV2 version")?;
    if version != BV2_SUPPORTED_VERSION {
        return Err(FormatError::UnsupportedVersion {
            format: "BV2",
            version,
        });
    }

    let str_count = cur.read_bv2_uvarint("BV2 string count")? as usize;
    let node_count = cur.read_bv2_uvarint("BV2 node count")? as usize;
    let _reserved_a = cur.read_bv2_uvarint("BV2 reserved header 0")?;
    let int_count = cur.read_bv2_uvarint("BV2 int count")? as usize;
    let _reserved_b = cur.read_bv2_uvarint("BV2 reserved header 1")?;

    if str_count > cur.remaining() / 2 {
        return Err(FormatError::Truncated {
            context: "BV2 string table",
            needed: str_count.saturating_mul(2),
            available: cur.remaining(),
        });
    }
    let mut str_lens = Vec::with_capacity(str_count);
    for _ in 0..str_count {
        str_lens.push(cur.read_bv2_uvarint("BV2 string length")?);
    }

    let mut strings = Vec::with_capacity(str_count);
    for raw_len in str_lens {
        let byte_len = ((raw_len >> 1) as usize) + 1;
        let bytes = cur.read_exact(byte_len, "BV2 string bytes")?;
        let trimmed = bytes.strip_suffix(b"\0").unwrap_or(bytes);
        strings.push(String::from_utf8_lossy(trimmed).into_owned());
    }

    if int_count > cur.remaining() {
        return Err(FormatError::Truncated {
            context: "BV2 int table",
            needed: int_count,
            available: cur.remaining(),
        });
    }
    let mut ints = Vec::with_capacity(int_count);
    for _ in 0..int_count {
        ints.push(cur.read_bv2_svarint("BV2 int table entry")?);
    }

    if node_count > cur.remaining() {
        return Err(FormatError::Truncated {
            context: "BV2 node table",
            needed: node_count,
            available: cur.remaining(),
        });
    }
    let mut nodes: Vec<Bv2NodeEntry> = Vec::with_capacity(node_count);
    let mut ipos: usize = 0;
    let mut budget = MaterializeBudget::default();

    for _ in 0..node_count {
        let raw_tag = cur.read_bv2_uvarint("BV2 node tag")?;
        let tag = raw_tag >> 1;
        let entry = decode_bv2_node(tag, &ints, &mut ipos, &strings, &nodes, &mut budget)?;
        nodes.push(entry);
    }

    let root = nodes
        .pop()
        .map(|entry| entry.node)
        .unwrap_or(BinaryValueNode::Null);
    Ok((version, root))
}

fn decode_bv2_node(
    tag: u32,
    ints: &[i32],
    ipos: &mut usize,
    strings: &[String],
    nodes: &[Bv2NodeEntry],
    budget: &mut MaterializeBudget,
) -> Result<Bv2NodeEntry, FormatError> {
    let take_i32 = |pos: &mut usize| -> Result<i32, FormatError> {
        let val = *ints.get(*pos).ok_or(FormatError::Truncated {
            context: "BV2 int pool",
            needed: *pos + 1,
            available: ints.len(),
        })?;
        *pos += 1;
        Ok(val)
    };

    budget.charge(1, NODE_BASE_BYTES)?;
    match tag {
        0 => {
            let arr_len_raw = take_i32(ipos)?;
            let map_len_raw = take_i32(ipos)?;
            let arr_len = usize::try_from(arr_len_raw.max(0)).unwrap_or(0);
            let map_len = usize::try_from(map_len_raw.max(0)).unwrap_or(0);
            let needed_ints = map_len
                .checked_mul(2)
                .and_then(|m| m.checked_add(arr_len))
                .ok_or_else(|| FormatError::InvalidData("BV2 table size overflow".to_string()))?;
            let avail_ints = ints.len().saturating_sub(*ipos);
            if needed_ints > avail_ints {
                return Err(FormatError::Truncated {
                    context: "BV2 table entries",
                    needed: needed_ints,
                    available: avail_ints,
                });
            }

            let mut total_nodes = 1usize;
            let mut total_bytes = NODE_BASE_BYTES;
            let mut max_child_depth = 0usize;

            let mut arr = Vec::with_capacity(arr_len);
            for _ in 0..arr_len {
                let item = resolve_bv2_ref(take_i32(ipos)?, strings, nodes, budget)?;
                total_nodes = total_nodes.saturating_add(item.nodes);
                total_bytes = total_bytes.saturating_add(item.bytes);
                max_child_depth = max_child_depth.max(item.depth);
                arr.push(item.node);
            }

            let mut keys = Vec::with_capacity(map_len);
            for _ in 0..map_len {
                let key = resolve_bv2_ref(take_i32(ipos)?, strings, nodes, budget)?;
                let key_str = key.node.to_map_key();
                let key_bytes = key_str.len();
                budget.charge(0, key_bytes)?;
                total_nodes = total_nodes.saturating_add(key.nodes);
                total_bytes = total_bytes
                    .saturating_add(key.bytes)
                    .saturating_add(key_bytes);
                max_child_depth = max_child_depth.max(key.depth);
                keys.push(key_str);
            }

            let mut map = BTreeMap::new();
            for key_str in keys {
                let val = resolve_bv2_ref(take_i32(ipos)?, strings, nodes, budget)?;
                total_nodes = total_nodes.saturating_add(val.nodes);
                total_bytes = total_bytes.saturating_add(val.bytes);
                max_child_depth = max_child_depth.max(val.depth);
                map.insert(key_str, val.node);
            }

            let depth = max_child_depth.saturating_add(1);
            if depth > MAX_NESTING_DEPTH {
                return Err(FormatError::InvalidData(
                    "BV2 nesting depth exceeded limit".to_string(),
                ));
            }
            Ok(Bv2NodeEntry {
                node: collapse_table_node(arr, map),
                nodes: total_nodes,
                bytes: total_bytes,
                depth,
            })
        }
        1 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Int(take_i32(ipos)? as i64),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        2 => {
            let a = take_i32(ipos)? as u32;
            let b = take_i32(ipos)? as u32;
            Ok(Bv2NodeEntry {
                node: BinaryValueNode::U32Pair([a, b]),
                nodes: 1,
                bytes: NODE_BASE_BYTES,
                depth: 0,
            })
        }
        3 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Bool(take_i32(ipos)? > 0),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        4 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Float(f32::from_bits(take_i32(ipos)? as u32) as f64),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        5 | 13 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Vec4([
                f32::from_bits(take_i32(ipos)? as u32),
                f32::from_bits(take_i32(ipos)? as u32),
                f32::from_bits(take_i32(ipos)? as u32),
                f32::from_bits(take_i32(ipos)? as u32),
            ]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        6 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Vec4([
                take_i32(ipos)? as f32,
                take_i32(ipos)? as f32,
                take_i32(ipos)? as f32,
                take_i32(ipos)? as f32,
            ]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        7 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Vec3([
                f32::from_bits(take_i32(ipos)? as u32),
                f32::from_bits(take_i32(ipos)? as u32),
                f32::from_bits(take_i32(ipos)? as u32),
            ]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        8 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Vec3([
                take_i32(ipos)? as f32,
                take_i32(ipos)? as f32,
                take_i32(ipos)? as f32,
            ]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        9 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Vec2([
                f32::from_bits(take_i32(ipos)? as u32),
                f32::from_bits(take_i32(ipos)? as u32),
            ]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        10 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Vec2([take_i32(ipos)? as f32, take_i32(ipos)? as f32]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        11 | 12 => Ok(Bv2NodeEntry {
            node: BinaryValueNode::Ivec4([
                take_i32(ipos)?,
                take_i32(ipos)?,
                take_i32(ipos)?,
                take_i32(ipos)?,
            ]),
            nodes: 1,
            bytes: NODE_BASE_BYTES,
            depth: 0,
        }),
        _ => Err(FormatError::UnsupportedFormat(format!(
            "unsupported BV2 node tag {tag}"
        ))),
    }
}

fn resolve_bv2_ref(
    raw: i32,
    strings: &[String],
    nodes: &[Bv2NodeEntry],
    budget: &mut MaterializeBudget,
) -> Result<Bv2NodeEntry, FormatError> {
    match raw & 3 {
        0 => {
            budget.charge(1, NODE_BASE_BYTES)?;
            Ok(Bv2NodeEntry {
                node: BinaryValueNode::Int((raw >> 2) as i64),
                nodes: 1,
                bytes: NODE_BASE_BYTES,
                depth: 0,
            })
        }
        1 => {
            budget.charge(1, NODE_BASE_BYTES)?;
            // Inline 30-bit float restores exponent bias by +/- 0x30000000 around sign.
            let shifted = raw >> 2;
            let bits = if shifted >= 0 {
                shifted.wrapping_add(0x3000_0000) as u32
            } else {
                shifted.wrapping_sub(0x3000_0000) as u32
            };
            Ok(Bv2NodeEntry {
                node: BinaryValueNode::Float(f32::from_bits(bits) as f64),
                nodes: 1,
                bytes: NODE_BASE_BYTES,
                depth: 0,
            })
        }
        2 => {
            let idx = usize::try_from(raw >> 3).map_err(|_| {
                FormatError::InvalidData(format!("negative BV2 string index {}", raw >> 3))
            })?;
            let s = strings.get(idx).ok_or_else(|| {
                FormatError::InvalidData(format!("BV2 string index {idx} out of bounds"))
            })?;
            let byte_cost = NODE_BASE_BYTES.saturating_add(s.len());
            budget.charge(1, byte_cost)?;
            Ok(Bv2NodeEntry {
                node: BinaryValueNode::String(s.clone()),
                nodes: 1,
                bytes: byte_cost,
                depth: 0,
            })
        }
        _ => {
            let code = raw >> 2;
            match code {
                0 => {
                    budget.charge(1, NODE_BASE_BYTES)?;
                    Ok(Bv2NodeEntry {
                        node: BinaryValueNode::Null,
                        nodes: 1,
                        bytes: NODE_BASE_BYTES,
                        depth: 0,
                    })
                }
                1 => {
                    budget.charge(1, NODE_BASE_BYTES)?;
                    Ok(Bv2NodeEntry {
                        node: BinaryValueNode::Bool(false),
                        nodes: 1,
                        bytes: NODE_BASE_BYTES,
                        depth: 0,
                    })
                }
                2 => {
                    budget.charge(1, NODE_BASE_BYTES)?;
                    Ok(Bv2NodeEntry {
                        node: BinaryValueNode::Bool(true),
                        nodes: 1,
                        bytes: NODE_BASE_BYTES,
                        depth: 0,
                    })
                }
                n if n >= 3 => {
                    let idx = (n - 3) as usize;
                    let entry = nodes.get(idx).ok_or_else(|| {
                        FormatError::InvalidData(format!("BV2 node index {idx} out of bounds"))
                    })?;
                    budget.charge(entry.nodes, entry.bytes)?;
                    Ok(Bv2NodeEntry {
                        node: entry.node.clone(),
                        nodes: entry.nodes,
                        bytes: entry.bytes,
                        depth: entry.depth,
                    })
                }
                _ => Err(FormatError::InvalidData(format!(
                    "negative BV2 node reference code {code}"
                ))),
            }
        }
    }
}

fn parse_bvm(data: &[u8]) -> Result<BinaryValueNode, FormatError> {
    let mut cur = Cursor::new(data, 4);
    let str_count = cur.read_bvm_uvarint("BVM string count")? as usize;
    if str_count > cur.remaining() {
        return Err(FormatError::Truncated {
            context: "BVM string table",
            needed: str_count,
            available: cur.remaining(),
        });
    }
    let mut strings = Vec::with_capacity(str_count);
    for _ in 0..str_count {
        let len = cur.read_bvm_uvarint("BVM string length")? as usize;
        let bytes = cur.read_exact(len, "BVM string bytes")?;
        strings.push(String::from_utf8_lossy(bytes).into_owned());
    }

    let mut last = BinaryValueNode::Null;
    let mut budget = MaterializeBudget::default();
    while cur.remaining() > 0 {
        let tag = cur.read_bvm_uvarint("BVM root tag")?;
        last = decode_bvm_node(tag, &mut cur, &strings, 0, &mut budget)?;
    }
    Ok(last)
}

fn decode_bvm_node(
    tag: u32,
    cur: &mut Cursor<'_>,
    strings: &[String],
    depth: usize,
    budget: &mut MaterializeBudget,
) -> Result<BinaryValueNode, FormatError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(FormatError::InvalidData(
            "BVM nesting depth exceeded limit".to_string(),
        ));
    }
    budget.charge(1, NODE_BASE_BYTES)?;
    match tag {
        0 => Ok(BinaryValueNode::Null),
        1 => {
            let arr_len = cur.read_bvm_uvarint("BVM table array len")? as usize;
            let map_len = cur.read_bvm_uvarint("BVM table map len")? as usize;
            let min_bytes = map_len
                .checked_mul(2)
                .and_then(|m| m.checked_add(arr_len))
                .ok_or_else(|| FormatError::InvalidData("BVM table size overflow".to_string()))?;
            if min_bytes > cur.remaining() {
                return Err(FormatError::Truncated {
                    context: "BVM table entries",
                    needed: min_bytes,
                    available: cur.remaining(),
                });
            }

            let mut arr = Vec::with_capacity(arr_len);
            for _ in 0..arr_len {
                let item_tag = cur.read_bvm_uvarint("BVM array item tag")?;
                arr.push(decode_bvm_node(
                    item_tag,
                    cur,
                    strings,
                    depth + 1,
                    budget,
                )?);
            }

            let mut map = BTreeMap::new();
            for _ in 0..map_len {
                let key_tag = cur.read_bvm_uvarint("BVM map key tag")?;
                let key_node = decode_bvm_node(key_tag, cur, strings, depth + 1, budget)?;
                let key_str = key_node.to_map_key();
                budget.charge(0, key_str.len())?;
                let val_tag = cur.read_bvm_uvarint("BVM map val tag")?;
                let val_node = decode_bvm_node(val_tag, cur, strings, depth + 1, budget)?;
                map.insert(key_str, val_node);
            }
            Ok(collapse_table_node(arr, map))
        }
        2 => Ok(BinaryValueNode::Bool(true)),
        3 => Ok(BinaryValueNode::Bool(false)),
        4 => Ok(BinaryValueNode::Int(cur.read_bvm_svarint("BVM int")? as i64)),
        5 => {
            let lo = cur.read_u32_le("BVM pair lo")?;
            let hi = cur.read_u32_le("BVM pair hi")?;
            Ok(BinaryValueNode::U32Pair([lo, hi]))
        }
        6 => Ok(BinaryValueNode::Float(cur.read_f32_le("BVM float")? as f64)),
        7 => Ok(BinaryValueNode::Vec4([
            cur.read_f32_le("BVM vec4 x")?,
            cur.read_f32_le("BVM vec4 y")?,
            cur.read_f32_le("BVM vec4 z")?,
            cur.read_f32_le("BVM vec4 w")?,
        ])),
        8 => Ok(BinaryValueNode::Vec4([
            cur.read_bvm_svarint("BVM ivec4 x")? as f32,
            cur.read_bvm_svarint("BVM ivec4 y")? as f32,
            cur.read_bvm_svarint("BVM ivec4 z")? as f32,
            cur.read_bvm_svarint("BVM ivec4 w")? as f32,
        ])),
        9 => Ok(BinaryValueNode::Vec3([
            cur.read_f32_le("BVM vec3 x")?,
            cur.read_f32_le("BVM vec3 y")?,
            cur.read_f32_le("BVM vec3 z")?,
        ])),
        10 => Ok(BinaryValueNode::Vec3([
            cur.read_bvm_svarint("BVM ivec3 x")? as f32,
            cur.read_bvm_svarint("BVM ivec3 y")? as f32,
            cur.read_bvm_svarint("BVM ivec3 z")? as f32,
        ])),
        11 => Ok(BinaryValueNode::Vec2([
            cur.read_f32_le("BVM vec2 x")?,
            cur.read_f32_le("BVM vec2 y")?,
        ])),
        12 => Ok(BinaryValueNode::Vec2([
            cur.read_bvm_svarint("BVM ivec2 x")? as f32,
            cur.read_bvm_svarint("BVM ivec2 y")? as f32,
        ])),
        13 | 14 => {
            let idx = cur.read_bvm_uvarint("BVM string index")? as usize;
            let s = strings.get(idx).ok_or_else(|| {
                FormatError::InvalidData(format!("BVM string index {idx} out of bounds"))
            })?;
            budget.charge(0, s.len())?;
            Ok(BinaryValueNode::String(s.clone()))
        }
        15 | 16 => Ok(BinaryValueNode::Ivec4([
            cur.read_u32_le("BVM rect0")? as i32,
            cur.read_u32_le("BVM rect1")? as i32,
            cur.read_u32_le("BVM rect2")? as i32,
            cur.read_u32_le("BVM rect3")? as i32,
        ])),
        _ => Err(FormatError::UnsupportedFormat(format!(
            "unsupported BVM node tag {tag}"
        ))),
    }
}

fn collapse_table_node(
    arr: Vec<BinaryValueNode>,
    mut map: BTreeMap<String, BinaryValueNode>,
) -> BinaryValueNode {
    if arr.is_empty() && !map.is_empty() {
        BinaryValueNode::Map(map)
    } else if map.is_empty() {
        BinaryValueNode::Array(arr)
    } else {
        map.insert("_array".to_string(), BinaryValueNode::Array(arr));
        BinaryValueNode::Map(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bvm_roundtrip_table_with_parent_and_textures() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\xffBVM");
        let strings = [
            "Parent",
            "base.mmaterial",
            "textures",
            "name",
            "Color",
            "value",
            "tex/a.dds",
        ];
        buf.push(strings.len() as u8);
        for s in strings {
            buf.push(s.len() as u8);
            buf.extend_from_slice(s.as_bytes());
        }
        buf.extend_from_slice(&[1, 0, 2]);
        buf.extend_from_slice(&[13, 0, 13, 1]);
        buf.extend_from_slice(&[13, 2, 1, 1, 0]);
        buf.extend_from_slice(&[1, 0, 2, 13, 3, 13, 4, 13, 5, 13, 6]);

        let info = inspect_material(&buf).expect("parse synthetic BVM");
        assert_eq!(info.format(), BinaryValueFormat::Bvm);
        assert_eq!(info.parent(), Some("base.mmaterial"));
        assert_eq!(info.textures().len(), 1);
        assert_eq!(info.textures()[0].name(), "Color");
        assert_eq!(info.textures()[0].path(), "tex/a.dds");
        assert_eq!(info.textures()[0].slot(), "albedo");
    }
}
