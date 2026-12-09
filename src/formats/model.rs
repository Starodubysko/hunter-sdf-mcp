//! Snowdrop `MMB` mesh and skeleton parser with `.obj`, `.skeleton.json` and `.gltf` exporters.

use std::fmt::Write as _;

use serde::Serialize;

use super::{hex_preview, FormatError};

const MAGIC_MMB: [u8; 3] = *b"MMB";
const POS_I16_SCALE: f32 = 1.0 / 32767.0;
const UV_I16_DIV: f32 = 32767.0;
const NORM_EPS: f32 = 1.1920929e-7;

/// Axis-aligned 3D bounding box in swizzled `(+Z, -X, +Y)` coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BoundingBox3 {
    min: [f32; 3],
    max: [f32; 3],
}

impl BoundingBox3 {
    fn from_points(points: &[[f32; 3]]) -> Option<Self> {
        let first = *points.first()?;
        let mut min = first;
        let mut max = first;
        for p in &points[1..] {
            for c in 0..3 {
                if p[c] < min[c] {
                    min[c] = p[c];
                }
                if p[c] > max[c] {
                    max[c] = p[c];
                }
            }
        }
        Some(Self { min, max })
    }

    fn union(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(x), Some(y)) => Some(Self {
                min: [
                    x.min[0].min(y.min[0]),
                    x.min[1].min(y.min[1]),
                    x.min[2].min(y.min[2]),
                ],
                max: [
                    x.max[0].max(y.max[0]),
                    x.max[1].max(y.max[1]),
                    x.max[2].max(y.max[2]),
                ],
            }),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    }

    pub fn min(&self) -> [f32; 3] {
        self.min
    }

    pub fn max(&self) -> [f32; 3] {
        self.max
    }

    pub fn center(&self) -> [f32; 3] {
        [
            0.5 * (self.min[0] + self.max[0]),
            0.5 * (self.min[1] + self.max[1]),
            0.5 * (self.min[2] + self.max[2]),
        ]
    }

    pub fn size(&self) -> [f32; 3] {
        [
            self.max[0] - self.min[0],
            self.max[1] - self.min[1],
            self.max[2] - self.min[2],
        ]
    }
}

/// UV bounding rectangle for one texture coordinate channel.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct UvBounds {
    channel: u8,
    min: [f32; 2],
    max: [f32; 2],
}

impl UvBounds {
    fn from_uvs(channel: u8, uvs: &[[f32; 2]]) -> Option<Self> {
        let first = *uvs.first()?;
        let mut min = first;
        let mut max = first;
        for uv in &uvs[1..] {
            if uv[0] < min[0] {
                min[0] = uv[0];
            }
            if uv[1] < min[1] {
                min[1] = uv[1];
            }
            if uv[0] > max[0] {
                max[0] = uv[0];
            }
            if uv[1] > max[1] {
                max[1] = uv[1];
            }
        }
        Some(Self { channel, min, max })
    }

    pub fn channel(&self) -> u8 {
        self.channel
    }

    pub fn min(&self) -> [f32; 2] {
        self.min
    }

    pub fn max(&self) -> [f32; 2] {
        self.max
    }
}

/// Decomposed local TRS and 4x4 bind matrix for a skeleton bone in swizzled coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BoneTransform {
    translation: [f32; 3],
    rotation_quat: [f32; 4],
    scale: [f32; 3],
    bind_matrix: [f32; 16],
}

impl BoneTransform {
    pub fn translation(&self) -> [f32; 3] {
        self.translation
    }

    pub fn rotation_quat(&self) -> [f32; 4] {
        self.rotation_quat
    }

    pub fn scale(&self) -> [f32; 3] {
        self.scale
    }

    pub fn bind_matrix(&self) -> [f32; 16] {
        self.bind_matrix
    }
}

/// Skeleton bone descriptor with parent index, local bind pose, world position and head-relative offset.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoneInfo {
    index: usize,
    name: String,
    parent_index: Option<usize>,
    raw_parent_index: i16,
    transform: BoneTransform,
    world_position: [f32; 3],
    head_relative_offset: Option<[f32; 3]>,
}

impl BoneInfo {
    pub fn index(&self) -> usize {
        self.index
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn parent_index(&self) -> Option<usize> {
        self.parent_index
    }

    pub fn raw_parent_index(&self) -> i16 {
        self.raw_parent_index
    }

    pub fn transform(&self) -> &BoneTransform {
        &self.transform
    }

    pub fn world_position(&self) -> [f32; 3] {
        self.world_position
    }

    pub fn head_relative_offset(&self) -> Option<[f32; 3]> {
        self.head_relative_offset
    }
}

/// Summary of a single LOD stream entry inside an MMB mesh record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LodSummary {
    lod_index: usize,
    vertex_count: u32,
    index_count: u32,
    triangle_count: u32,
    stream0_offset: u32,
    stream1_offset: u32,
    index_offset: u32,
}

impl LodSummary {
    pub fn lod_index(&self) -> usize {
        self.lod_index
    }

    pub fn vertex_count(&self) -> u32 {
        self.vertex_count
    }

    pub fn index_count(&self) -> u32 {
        self.index_count
    }

    pub fn triangle_count(&self) -> u32 {
        self.triangle_count
    }

    pub fn stream0_offset(&self) -> u32 {
        self.stream0_offset
    }

    pub fn stream1_offset(&self) -> u32 {
        self.stream1_offset
    }

    pub fn index_offset(&self) -> u32 {
        self.index_offset
    }
}

/// Metadata summary for a single mesh inside an MMB model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MeshMetadata {
    name: String,
    vertex_count: usize,
    triangle_count: usize,
    lod_count: usize,
    lods: Vec<LodSummary>,
    bone_palette_len: usize,
    uv_channel_count: usize,
    uv_scales: Vec<f32>,
    has_normals: bool,
    has_vertex_colors: bool,
    has_skinning: bool,
    bounds: Option<BoundingBox3>,
    uv_bounds: Vec<UvBounds>,
}

impl MeshMetadata {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn vertex_count(&self) -> usize {
        self.vertex_count
    }

    pub fn triangle_count(&self) -> usize {
        self.triangle_count
    }

    pub fn lod_count(&self) -> usize {
        self.lod_count
    }

    pub fn lods(&self) -> &[LodSummary] {
        &self.lods
    }

    pub fn bone_palette_len(&self) -> usize {
        self.bone_palette_len
    }

    pub fn uv_channel_count(&self) -> usize {
        self.uv_channel_count
    }

    pub fn uv_scales(&self) -> &[f32] {
        &self.uv_scales
    }

    pub fn has_normals(&self) -> bool {
        self.has_normals
    }

    pub fn has_vertex_colors(&self) -> bool {
        self.has_vertex_colors
    }

    pub fn has_skinning(&self) -> bool {
        self.has_skinning
    }

    pub fn bounds(&self) -> Option<&BoundingBox3> {
        self.bounds.as_ref()
    }

    pub fn uv_bounds(&self) -> &[UvBounds] {
        &self.uv_bounds
    }
}

/// Top-level inspection metadata for a Snowdrop `MMB` model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelMetadata {
    version: u8,
    header_bytes: u32,
    hash: u32,
    bone_count: usize,
    head_bone_name: Option<String>,
    bones: Vec<BoneInfo>,
    mesh_count: usize,
    meshes: Vec<MeshMetadata>,
    total_vertices: usize,
    total_triangles: usize,
    bounds: Option<BoundingBox3>,
}

impl ModelMetadata {
    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn header_bytes(&self) -> u32 {
        self.header_bytes
    }

    pub fn hash(&self) -> u32 {
        self.hash
    }

    pub fn bone_count(&self) -> usize {
        self.bone_count
    }

    pub fn head_bone_name(&self) -> Option<&str> {
        self.head_bone_name.as_deref()
    }

    pub fn bones(&self) -> &[BoneInfo] {
        &self.bones
    }

    pub fn mesh_count(&self) -> usize {
        self.mesh_count
    }

    pub fn meshes(&self) -> &[MeshMetadata] {
        &self.meshes
    }

    pub fn total_vertices(&self) -> usize {
        self.total_vertices
    }

    pub fn total_triangles(&self) -> usize {
        self.total_triangles
    }

    pub fn bounds(&self) -> Option<&BoundingBox3> {
        self.bounds.as_ref()
    }
}

/// Decoded LOD 0 mesh buffers for `.obj`, `.gltf` or custom export.
#[derive(Debug, Clone)]
pub struct DecodedMesh {
    metadata: MeshMetadata,
    positions: Vec<[f32; 3]>,
    normals: Vec<[f32; 3]>,
    uv_channels: Vec<Vec<[f32; 2]>>,
    colors: Vec<[u8; 4]>,
    bone_indices: Vec<[u16; 4]>,
    bone_weights: Vec<[f32; 4]>,
    indices: Vec<u32>,
}

impl DecodedMesh {
    pub fn metadata(&self) -> &MeshMetadata {
        &self.metadata
    }

    pub fn name(&self) -> &str {
        self.metadata.name()
    }

    pub fn positions(&self) -> &[[f32; 3]] {
        &self.positions
    }

    pub fn normals(&self) -> &[[f32; 3]] {
        &self.normals
    }

    pub fn uv_channels(&self) -> &[Vec<[f32; 2]>] {
        &self.uv_channels
    }

    pub fn colors(&self) -> &[[u8; 4]] {
        &self.colors
    }

    pub fn bone_indices(&self) -> &[[u16; 4]] {
        &self.bone_indices
    }

    pub fn bone_weights(&self) -> &[[f32; 4]] {
        &self.bone_weights
    }

    pub fn indices(&self) -> &[u32] {
        &self.indices
    }
}

/// Decoded Snowdrop `MMB` model containing skeleton metadata and LOD 0 meshes.
#[derive(Debug, Clone)]
pub struct DecodedModel {
    metadata: ModelMetadata,
    meshes: Vec<DecodedMesh>,
    world_matrices: Vec<[f32; 16]>,
}

impl DecodedModel {
    pub fn metadata(&self) -> &ModelMetadata {
        &self.metadata
    }

    pub fn meshes(&self) -> &[DecodedMesh] {
        &self.meshes
    }
}

#[derive(Debug, Clone, Copy)]
struct AttrDesc {
    format: u16,
    kind: u8,
    idx_and_stream: u8,
}

impl AttrDesc {
    fn is_secondary_stream(self) -> bool {
        (self.idx_and_stream & 0x80) != 0
    }

    fn channel(self) -> u8 {
        self.idx_and_stream & 0x7F
    }
}

#[derive(Debug, Clone, Copy)]
struct RawLodRecord {
    vertex_count: u32,
    index_count: u32,
    base_stream_off: u32,
    stream1_rel_off: u32,
    index_rel_off: u32,
    stream0_abs_off: u32,
}

struct RawMeshRecord {
    name: String,
    attrs0: Vec<AttrDesc>,
    attrs1: Vec<AttrDesc>,
    bone_palette: Vec<u16>,
    lods: Vec<RawLodRecord>,
    ext_streams: Vec<Vec<u32>>,
    uv_scales: Vec<f32>,
    stride0: u16,
    stride1: u16,
    index_type: u16,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn ensure_remaining(&self, needed: usize, context: &'static str) -> Result<(), FormatError> {
        if self.remaining() < needed {
            return Err(FormatError::Truncated {
                context,
                needed,
                available: self.remaining(),
            });
        }
        Ok(())
    }

    fn skip(&mut self, n: usize, ctx: &'static str) -> Result<(), FormatError> {
        self.ensure_remaining(n, ctx)?;
        self.pos += n;
        Ok(())
    }

    fn read_bytes(&mut self, n: usize, ctx: &'static str) -> Result<&'a [u8], FormatError> {
        self.ensure_remaining(n, ctx)?;
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_attr_table(&mut self, ctx: &'static str) -> Result<Vec<AttrDesc>, FormatError> {
        let count = self.read_u16(ctx)? as usize;
        self.ensure_remaining(count.saturating_mul(4), ctx)?;
        let mut attrs = Vec::with_capacity(count);
        for _ in 0..count {
            attrs.push(AttrDesc {
                format: self.read_u16(ctx)?,
                kind: self.read_u8(ctx)?,
                idx_and_stream: self.read_u8(ctx)?,
            });
        }
        Ok(attrs)
    }

    fn read_u8(&mut self, ctx: &'static str) -> Result<u8, FormatError> {
        Ok(self.read_bytes(1, ctx)?[0])
    }

    fn read_u16(&mut self, ctx: &'static str) -> Result<u16, FormatError> {
        let b = self.read_bytes(2, ctx)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_i16(&mut self, ctx: &'static str) -> Result<i16, FormatError> {
        let b = self.read_bytes(2, ctx)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self, ctx: &'static str) -> Result<u32, FormatError> {
        let b = self.read_bytes(4, ctx)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_f32(&mut self, ctx: &'static str) -> Result<f32, FormatError> {
        Ok(f32::from_bits(self.read_u32(ctx)?))
    }

    fn read_len_string(&mut self, ctx: &'static str) -> Result<String, FormatError> {
        let len = self.read_u16(ctx)? as usize;
        let bytes = self.read_bytes(len, ctx)?;
        let trimmed = bytes.strip_suffix(b"\0").unwrap_or(bytes);
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }
}

/// Parses a Snowdrop `MMB` binary payload into skeleton metadata and decoded LOD 0 meshes.
pub fn parse_model(data: &[u8]) -> Result<DecodedModel, FormatError> {
    if data.len() < 12 {
        return Err(FormatError::Truncated {
            context: "MMB header",
            needed: 12,
            available: data.len(),
        });
    }
    if data[..3] != MAGIC_MMB {
        return Err(FormatError::InvalidMagic {
            expected: "MMB",
            actual: hex_preview(&data[..4.min(data.len())]),
        });
    }

    let mut rd = Reader::new(data);
    rd.skip(3, "MMB magic")?;
    let version = rd.read_u8("MMB version")?;
    let (header_bytes, hash, bone_count) = if version > 14 {
        let hb = rd.read_u32("MMB header_bytes")?;
        let h = rd.read_u32("MMB hash")?;
        let bc = rd.read_u32("MMB bone_count")? as usize;
        (hb, h, bc)
    } else {
        let h = rd.read_u32("MMB legacy hash")?;
        let bc = rd.read_u32("MMB legacy bone_count")? as usize;
        (0, h, bc)
    };

    let (bones, world_matrices, head_bone_name) = parse_bones(&mut rd, bone_count)?;
    let mesh_count = rd.read_u32("MMB mesh_count")? as usize;
    rd.ensure_remaining(mesh_count.saturating_mul(32), "MMB mesh table")?;
    let mut raw_meshes = Vec::with_capacity(mesh_count);
    for _ in 0..mesh_count {
        raw_meshes.push(parse_mesh_record(&mut rd, version)?);
    }

    let mut decoded_meshes = Vec::with_capacity(raw_meshes.len());
    let mut mesh_metas = Vec::with_capacity(raw_meshes.len());
    let mut total_vertices = 0usize;
    let mut total_triangles = 0usize;
    let mut model_bounds: Option<BoundingBox3> = None;

    for raw in &raw_meshes {
        let mesh = decode_mesh_lod0(data, raw)?;
        total_vertices = total_vertices.saturating_add(mesh.positions.len());
        total_triangles = total_triangles.saturating_add(mesh.indices.len() / 3);
        model_bounds = BoundingBox3::union(model_bounds, mesh.metadata.bounds);
        mesh_metas.push(mesh.metadata.clone());
        decoded_meshes.push(mesh);
    }

    let metadata = ModelMetadata {
        version,
        header_bytes,
        hash,
        bone_count: bones.len(),
        head_bone_name,
        bones,
        mesh_count: mesh_metas.len(),
        meshes: mesh_metas,
        total_vertices,
        total_triangles,
        bounds: model_bounds,
    };

    Ok(DecodedModel {
        metadata,
        meshes: decoded_meshes,
        world_matrices,
    })
}

/// Inspects a Snowdrop `MMB` binary payload and returns its structured metadata.
pub fn inspect_model(data: &[u8]) -> Result<ModelMetadata, FormatError> {
    Ok(parse_model(data)?.metadata)
}

/// Exports all LOD 0 meshes of a decoded `MMB` model to Wavefront `.obj` text.
pub fn export_obj(model: &DecodedModel) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# MMB v{} ({} meshes, {} bones)",
        model.metadata.version, model.metadata.mesh_count, model.metadata.bone_count
    );

    let mut v_base: usize = 1;
    let mut vt_base: usize = 1;
    let mut vn_base: usize = 1;

    for mesh in &model.meshes {
        let safe_name = sanitize_obj_name(mesh.name());
        let _ = writeln!(out, "o {safe_name}");
        let _ = writeln!(out, "g {safe_name}");

        for p in &mesh.positions {
            let _ = writeln!(out, "v {:.6} {:.6} {:.6}", p[0], p[1], p[2]);
        }

        let has_uv = mesh.uv_channels.first().is_some_and(|u| u.len() == mesh.positions.len());
        if let Some(uv0) = mesh.uv_channels.first() {
            if has_uv {
                for uv in uv0 {
                    // Flip V for standard OBJ bottom-left UV origin.
                    let _ = writeln!(out, "vt {:.6} {:.6}", uv[0], 1.0 - uv[1]);
                }
            }
        }

        let has_vn = mesh.normals.len() == mesh.positions.len();
        if has_vn {
            for n in &mesh.normals {
                let _ = writeln!(out, "vn {:.6} {:.6} {:.6}", n[0], n[1], n[2]);
            }
        }

        for tri in mesh.indices.chunks_exact(3) {
            let [i0, i1, i2] = [tri[0] as usize, tri[1] as usize, tri[2] as usize];
            if i0 >= mesh.positions.len() || i1 >= mesh.positions.len() || i2 >= mesh.positions.len() {
                continue;
            }
            let _ = match (has_uv, has_vn) {
                (true, true) => writeln!(
                    out,
                    "f {}/{}/{} {}/{}/{} {}/{}/{}",
                    v_base + i0, vt_base + i0, vn_base + i0,
                    v_base + i1, vt_base + i1, vn_base + i1,
                    v_base + i2, vt_base + i2, vn_base + i2,
                ),
                (true, false) => writeln!(
                    out,
                    "f {}/{} {}/{} {}/{}",
                    v_base + i0, vt_base + i0, v_base + i1, vt_base + i1, v_base + i2, vt_base + i2,
                ),
                (false, true) => writeln!(
                    out,
                    "f {}//{} {}//{} {}//{}",
                    v_base + i0, vn_base + i0, v_base + i1, vn_base + i1, v_base + i2, vn_base + i2,
                ),
                (false, false) => writeln!(out, "f {} {} {}", v_base + i0, v_base + i1, v_base + i2),
            };
        }

        v_base += mesh.positions.len();
        if has_uv {
            vt_base += mesh.positions.len();
        }
        if has_vn {
            vn_base += mesh.positions.len();
        }
    }
    out
}

/// Exports skeleton hierarchy, bind poses, head-relative offsets and mesh/UV bounds as pretty JSON.
pub fn export_skeleton_json(model: &DecodedModel) -> Result<String, FormatError> {
    Ok(serde_json::to_string_pretty(&model.metadata)?)
}

/// Exports a decoded `MMB` model to a glTF 2.0 JSON document with an embedded base64 buffer.
pub fn export_gltf_embedded(model: &DecodedModel) -> Result<String, FormatError> {
    let mut bin = Vec::<u8>::new();
    let mut buffer_views = Vec::<serde_json::Value>::new();
    let mut accessors = Vec::<serde_json::Value>::new();
    let mut gltf_meshes = Vec::<serde_json::Value>::new();
    let mut nodes = Vec::<serde_json::Value>::new();
    let mut scene_roots = Vec::<usize>::new();
    let mut skins = Vec::<serde_json::Value>::new();

    let mut push_acc = |bytes: &[u8],
                        target: Option<u32>,
                        comp: u32,
                        count: usize,
                        kind: &str,
                        bounds: Option<BoundingBox3>|
     -> usize {
        while bin.len() % 4 != 0 {
            bin.push(0);
        }
        let byte_offset = bin.len();
        bin.extend_from_slice(bytes);
        let view_idx = buffer_views.len();
        let mut view = serde_json::json!({
            "buffer": 0, "byteOffset": byte_offset, "byteLength": bytes.len(),
        });
        if let Some(t) = target {
            view["target"] = serde_json::json!(t);
        }
        buffer_views.push(view);
        let acc_idx = accessors.len();
        let mut acc = serde_json::json!({
            "bufferView": view_idx, "componentType": comp, "count": count, "type": kind,
        });
        if let Some(b) = bounds {
            acc["min"] = serde_json::json!(b.min);
            acc["max"] = serde_json::json!(b.max);
        }
        accessors.push(acc);
        acc_idx
    };

    // Emit skeleton joint nodes first so skin joints reference indices 0..bone_count.
    let bone_count = model.metadata.bones.len();
    let mut children_map: Vec<Vec<usize>> = vec![Vec::new(); bone_count];
    for bone in &model.metadata.bones {
        match bone.parent_index {
            Some(p) if p < bone_count && p != bone.index => children_map[p].push(bone.index),
            _ => scene_roots.push(bone.index),
        }
    }
    for bone in &model.metadata.bones {
        let mut node = serde_json::json!({
            "name": bone.name,
            "translation": bone.transform.translation,
            "rotation": bone.transform.rotation_quat,
            "scale": bone.transform.scale,
        });
        if !children_map[bone.index].is_empty() {
            node["children"] = serde_json::json!(children_map[bone.index]);
        }
        nodes.push(node);
    }

    let any_skinned = bone_count > 0
        && model
            .meshes
            .iter()
            .any(|m| m.metadata.has_skinning && m.bone_indices.len() == m.positions.len());

    let skin_index = if any_skinned {
        let mut ibm_bytes = Vec::with_capacity(bone_count * 64);
        for wm in &model.world_matrices {
            for f in mat4_invert_affine(wm) {
                ibm_bytes.extend_from_slice(&f.to_le_bytes());
            }
        }
        let ibm_acc = push_acc(&ibm_bytes, None, 5126, bone_count, "MAT4", None);
        let joints: Vec<usize> = (0..bone_count).collect();
        let idx = skins.len();
        skins.push(serde_json::json!({ "inverseBindMatrices": ibm_acc, "joints": joints }));
        Some(idx)
    } else {
        None
    };

    for mesh in &model.meshes {
        if mesh.positions.is_empty() || mesh.indices.is_empty() {
            continue;
        }
        let vcount = mesh.positions.len();
        let mut attributes = serde_json::Map::new();

        let pos_bytes: Vec<u8> = mesh.positions.iter().flat_map(|p| p.iter().flat_map(|f| f.to_le_bytes())).collect();
        let bounds = mesh.metadata.bounds.unwrap_or(BoundingBox3 { min: [0.0; 3], max: [0.0; 3] });
        let pos_acc = push_acc(&pos_bytes, Some(34962), 5126, vcount, "VEC3", Some(bounds));
        attributes.insert("POSITION".to_string(), serde_json::json!(pos_acc));

        if mesh.normals.len() == vcount {
            let nrm_bytes: Vec<u8> = mesh.normals.iter().flat_map(|n| n.iter().flat_map(|f| f.to_le_bytes())).collect();
            let nrm_acc = push_acc(&nrm_bytes, Some(34962), 5126, vcount, "VEC3", None);
            attributes.insert("NORMAL".to_string(), serde_json::json!(nrm_acc));
        }

        for (ch, uv_chan) in mesh.uv_channels.iter().enumerate() {
            if uv_chan.len() == vcount {
                let uv_bytes: Vec<u8> = uv_chan.iter().flat_map(|uv| uv.iter().flat_map(|f| f.to_le_bytes())).collect();
                let uv_acc = push_acc(&uv_bytes, Some(34962), 5126, vcount, "VEC2", None);
                attributes.insert(format!("TEXCOORD_{ch}"), serde_json::json!(uv_acc));
            }
        }

        let mesh_skinned = skin_index.is_some()
            && mesh.metadata.has_skinning
            && mesh.bone_indices.len() == vcount
            && mesh.bone_weights.len() == vcount;
        if mesh_skinned {
            let mut j_bytes = Vec::with_capacity(vcount * 8);
            let mut w_bytes = Vec::with_capacity(vcount * 16);
            for i in 0..vcount {
                let mut w = mesh.bone_weights[i];
                let sum = w[0] + w[1] + w[2] + w[3];
                if sum > NORM_EPS {
                    for x in &mut w {
                        *x /= sum;
                    }
                } else {
                    w = [1.0, 0.0, 0.0, 0.0];
                }
                for j in mesh.bone_indices[i] {
                    j_bytes.extend_from_slice(&(if (j as usize) < bone_count { j } else { 0 }).to_le_bytes());
                }
                for wf in w {
                    w_bytes.extend_from_slice(&wf.to_le_bytes());
                }
            }
            let j_acc = push_acc(&j_bytes, Some(34962), 5123, vcount, "VEC4", None);
            let w_acc = push_acc(&w_bytes, Some(34962), 5126, vcount, "VEC4", None);
            attributes.insert("JOINTS_0".to_string(), serde_json::json!(j_acc));
            attributes.insert("WEIGHTS_0".to_string(), serde_json::json!(w_acc));
        }

        let (idx_bytes, idx_comp) =
            if vcount > (u16::MAX as usize) || mesh.indices.iter().any(|&i| i > u16::MAX as u32) {
                (mesh.indices.iter().flat_map(|i| i.to_le_bytes()).collect::<Vec<_>>(), 5125u32)
            } else {
                (mesh.indices.iter().flat_map(|&i| (i as u16).to_le_bytes()).collect::<Vec<_>>(), 5123u32)
            };
        let idx_acc = push_acc(&idx_bytes, Some(34963), idx_comp, mesh.indices.len(), "SCALAR", None);

        let mesh_idx = gltf_meshes.len();
        gltf_meshes.push(serde_json::json!({
            "name": mesh.name(),
            "primitives": [{ "attributes": attributes, "indices": idx_acc, "mode": 4 }]
        }));

        let node_idx = nodes.len();
        let mut node = serde_json::json!({ "name": mesh.name(), "mesh": mesh_idx });
        if mesh_skinned {
            if let Some(sk) = skin_index {
                node["skin"] = serde_json::json!(sk);
            }
        }
        nodes.push(node);
        scene_roots.push(node_idx);
    }

    let uri = format!(
        "data:application/octet-stream;base64,{}",
        encode_base64(&bin)
    );
    let mut doc = serde_json::json!({
        "asset": {
            "version": "2.0",
            "generator": "hunter-mcp"
        },
        "scene": 0,
        "scenes": [{
            "nodes": scene_roots
        }],
        "nodes": nodes,
        "meshes": gltf_meshes,
        "accessors": accessors,
        "bufferViews": buffer_views,
        "buffers": [{
            "byteLength": bin.len(),
            "uri": uri
        }]
    });
    if !skins.is_empty() {
        doc["skins"] = serde_json::json!(skins);
    }
    Ok(serde_json::to_string_pretty(&doc)?)
}

fn parse_bones(
    rd: &mut Reader<'_>,
    bone_count: usize,
) -> Result<(Vec<BoneInfo>, Vec<[f32; 16]>, Option<String>), FormatError> {
    rd.ensure_remaining(bone_count.saturating_mul(68), "MMB bone table")?;
    let mut raw_bones = Vec::with_capacity(bone_count);
    for idx in 0..bone_count {
        let name = rd.read_len_string("MMB bone name")?;
        let mut raw_mat = [0.0f32; 16];
        for slot in &mut raw_mat {
            *slot = rd.read_f32("MMB bone matrix")?;
        }
        let raw_parent = rd.read_i16("MMB bone parent")?;
        let swizzled = swizzle_bind_matrix(&raw_mat);
        let transform = decompose_matrix_trs(&swizzled);
        let parent_index = if raw_parent >= 0 && (raw_parent as usize) < bone_count {
            Some(raw_parent as usize)
        } else {
            None
        };
        raw_bones.push((idx, name, parent_index, raw_parent, transform));
    }

    let mut world_matrices = vec![MAT4_IDENTITY; bone_count];
    let mut state = vec![0u8; bone_count];
    for i in 0..bone_count {
        resolve_world_matrix(i, &raw_bones, &mut world_matrices, &mut state);
    }

    let head_idx = detect_head_bone(&raw_bones);
    let head_pos = head_idx.map(|hi| {
        let wm = &world_matrices[hi];
        [wm[12], wm[13], wm[14]]
    });
    let head_name = head_idx.map(|hi| raw_bones[hi].1.clone());

    let mut bones = Vec::with_capacity(bone_count);
    for (idx, name, parent_index, raw_parent_index, transform) in raw_bones {
        let wm = &world_matrices[idx];
        let world_position = [wm[12], wm[13], wm[14]];
        let head_relative_offset = head_pos.map(|hp| {
            [
                world_position[0] - hp[0],
                world_position[1] - hp[1],
                world_position[2] - hp[2],
            ]
        });
        bones.push(BoneInfo {
            index: idx,
            name,
            parent_index,
            raw_parent_index,
            transform,
            world_position,
            head_relative_offset,
        });
    }

    Ok((bones, world_matrices, head_name))
}

fn resolve_world_matrix(
    idx: usize,
    bones: &[(usize, String, Option<usize>, i16, BoneTransform)],
    worlds: &mut [[f32; 16]],
    state: &mut [u8],
) {
    // State: 0 = unvisited, 1 = visiting (cycle guard), 2 = resolved.
    if state[idx] != 0 {
        return;
    }
    state[idx] = 1;
    let local = bones[idx].4.bind_matrix;
    if let Some(parent) = bones[idx].2 {
        if parent != idx && state[parent] != 1 {
            resolve_world_matrix(parent, bones, worlds, state);
            worlds[idx] = mat4_mul_row(&local, &worlds[parent]);
            state[idx] = 2;
            return;
        }
    }
    worlds[idx] = local;
    state[idx] = 2;
}

fn detect_head_bone(
    bones: &[(usize, String, Option<usize>, i16, BoneTransform)],
) -> Option<usize> {
    let mut best: Option<(u8, usize)> = None;
    for (idx, name, _, _, _) in bones {
        let lower = name.to_ascii_lowercase();
        let priority = if lower == "head" || lower == "c_head" || lower == "bip001_head" {
            Some(0)
        } else if lower.ends_with("_head") && !lower.contains("lod") {
            Some(1)
        } else if lower.contains("head") && !lower.contains("end") && !lower.contains("lod") {
            Some(2)
        } else if lower.contains("head") {
            Some(3)
        } else {
            None
        };
        if let Some(p) = priority {
            if best.is_none_or(|(bp, _)| p < bp) {
                best = Some((p, *idx));
            }
        }
    }
    best.map(|(_, idx)| idx)
}

fn parse_mesh_record(rd: &mut Reader<'_>, version: u8) -> Result<RawMeshRecord, FormatError> {
    let name = rd.read_len_string("MMB mesh name")?;
    rd.skip(0x30, "MMB mesh bounds")?;
    if (version & 0xFE) == 10 {
        rd.skip(2, "MMB v10 flags")?;
    } else {
        rd.skip(1, "MMB mesh flag")?;
    }

    let attrs0 = rd.read_attr_table("MMB attr0 table")?;
    let attrs1 = if version >= 0x12 {
        rd.read_attr_table("MMB attr1 table")?
    } else {
        Vec::new()
    };

    let pal_cnt = rd.read_u16("MMB bone palette count")? as usize;
    rd.ensure_remaining(pal_cnt.saturating_mul(66), "MMB bone palette")?;
    let mut bone_palette = Vec::with_capacity(pal_cnt);
    for _ in 0..pal_cnt {
        rd.skip(64, "MMB bone palette matrix")?;
        bone_palette.push(rd.read_u16("MMB bone palette index")?);
    }

    let ext_flag: u16 = if version > 0x0D {
        if pal_cnt > 0 {
            rd.skip(2, "MMB palette pad")?;
        }
        if version > 0x11 {
            if !attrs1.is_empty() {
                rd.skip(3, "MMB v18 attr1 flags")?;
            }
            rd.read_u16("MMB v18 ext flag")?
        } else {
            rd.read_u8("MMB ext flag")? as u16
        }
    } else {
        0
    };

    let lod_cnt = rd.read_u8("MMB LOD count")? as usize;
    rd.skip(4, "MMB LOD header pad")?;

    let mut lods = Vec::with_capacity(lod_cnt);
    let mut ext_streams = Vec::new();
    let tail_skip = if version == 0x0B { 12 } else { 8 };

    for _ in 0..lod_cnt {
        let vertex_count = rd.read_u32("MMB LOD vertex_count")?;
        let index_count = rd.read_u32("MMB LOD index_count")?;
        let _unk8 = rd.read_u32("MMB LOD unk8")?;
        let base_stream_off = rd.read_u32("MMB LOD base_stream_off")?;
        let stream1_rel_off = rd.read_u32("MMB LOD stream1_rel_off")?;
        let index_rel_off = rd.read_u32("MMB LOD index_rel_off")?;
        let stream0_abs_off = rd.read_u32("MMB LOD stream0_abs_off")?;
        rd.skip(tail_skip, "MMB LOD tail")?;
        lods.push(RawLodRecord {
            vertex_count,
            index_count,
            base_stream_off,
            stream1_rel_off,
            index_rel_off,
            stream0_abs_off,
        });
        if version >= 0x0C && ext_flag != 0 {
            let dwords = if !attrs1.is_empty() { 6 } else { 7 };
            let mut block = Vec::with_capacity(dwords);
            for _ in 0..dwords {
                block.push(rd.read_u32("MMB ext stream dword")?);
            }
            ext_streams.push(block);
        }
    }
    if version >= 0x0C {
        let c1 = rd.read_u8("MMB trailing list 1 count")? as usize;
        rd.skip(c1 * 4, "MMB trailing list 1")?;
        if version > 0x0F {
            let c2 = rd.read_u8("MMB trailing list 2 count")? as usize;
            rd.skip(c2 * 4, "MMB trailing list 2")?;
        }
        rd.skip(4, "MMB trailing pad")?;
    } else {
        rd.skip(8, "MMB legacy post-LOD skip")?;
    }

    let num_uv_scales = rd.read_u8("MMB uv scale count")? as usize;
    let mut uv_scales = Vec::with_capacity(num_uv_scales);
    for _ in 0..num_uv_scales {
        uv_scales.push(rd.read_f32("MMB uv scale")?);
    }

    let stride0 = rd.read_u16("MMB stream0 stride")?;
    let stride1 = rd.read_u16("MMB stream1 stride")?;
    let index_type = rd.read_u16("MMB index type")?;
    rd.skip(14, "MMB stream descriptor tail")?;

    if version > 0x10 {
        // Version 17 carries a u32 count; version 18+ appends string records when non-zero.
        let extra_cnt = rd.read_u32("MMB v17+ extra count")?;
        if version >= 0x12 && extra_cnt > 0 {
            for _ in 0..extra_cnt {
                let _ = rd.read_len_string("MMB v18+ extra string")?;
                rd.skip(4, "MMB v18+ extra tag")?;
            }
        }
    }

    Ok(RawMeshRecord {
        name,
        attrs0,
        attrs1,
        bone_palette,
        lods,
        ext_streams,
        uv_scales,
        stride0,
        stride1,
        index_type,
    })
}

fn decode_mesh_lod0(data: &[u8], raw: &RawMeshRecord) -> Result<DecodedMesh, FormatError> {
    let lod_summaries: Vec<LodSummary> = raw
        .lods
        .iter()
        .enumerate()
        .map(|(lod_index, l)| {
            let s1 = l
                .stream1_rel_off
                .wrapping_add(l.stream0_abs_off)
                .wrapping_sub(l.base_stream_off);
            let idx_off = l
                .index_rel_off
                .wrapping_add(l.stream0_abs_off)
                .wrapping_sub(l.base_stream_off);
            LodSummary {
                lod_index,
                vertex_count: l.vertex_count,
                index_count: l.index_count,
                triangle_count: l.index_count / 3,
                stream0_offset: l.stream0_abs_off,
                stream1_offset: s1,
                index_offset: idx_off,
            }
        })
        .collect();

    let Some(lod0) = raw.lods.first().copied() else {
        return Ok(DecodedMesh {
            metadata: MeshMetadata {
                name: raw.name.clone(),
                vertex_count: 0,
                triangle_count: 0,
                lod_count: 0,
                lods: Vec::new(),
                bone_palette_len: raw.bone_palette.len(),
                uv_channel_count: 0,
                uv_scales: raw.uv_scales.clone(),
                has_normals: false,
                has_vertex_colors: false,
                has_skinning: false,
                bounds: None,
                uv_bounds: Vec::new(),
            },
            positions: Vec::new(),
            normals: Vec::new(),
            uv_channels: Vec::new(),
            colors: Vec::new(),
            bone_indices: Vec::new(),
            bone_weights: Vec::new(),
            indices: Vec::new(),
        });
    };

    let vcount = lod0.vertex_count as usize;
    let icount = lod0.index_count as usize;

    let (s0_off, s0_stride, s0_len) =
        if !raw.attrs1.is_empty() && raw.ext_streams.first().is_some_and(|e| e.len() >= 3) {
            let ext = &raw.ext_streams[0];
            let byte_len = ext[2] as usize;
            let stride = if vcount > 0 { byte_len / vcount } else { 0 };
            (ext[1] as usize, stride, byte_len)
        } else {
            let stride = raw.stride0 as usize;
            let byte_len = vcount.checked_mul(stride).ok_or_else(|| {
                FormatError::InvalidData("MMB vertex stream 0 size overflow".to_string())
            })?;
            (lod0.stream0_abs_off as usize, stride, byte_len)
        };

    let s1_stride = raw.stride1 as usize;
    let s1_off = if s1_stride > 0 {
        lod0.stream1_rel_off
            .wrapping_add(lod0.stream0_abs_off)
            .wrapping_sub(lod0.base_stream_off) as usize
    } else {
        0
    };
    let s1_len = vcount.checked_mul(s1_stride).ok_or_else(|| {
        FormatError::InvalidData("MMB vertex stream 1 size overflow".to_string())
    })?;

    if vcount > 0 && s0_stride == 0 && s1_stride == 0 {
        return Err(FormatError::InvalidData(
            "non-zero vertex count with zero vertex stride".to_string(),
        ));
    }

    let idx_off = lod0
        .index_rel_off
        .wrapping_add(lod0.stream0_abs_off)
        .wrapping_sub(lod0.base_stream_off) as usize;
    let idx_elem_bytes = if raw.index_type == 1 { 4 } else { 2 };
    let idx_len = icount.checked_mul(idx_elem_bytes).ok_or_else(|| {
        FormatError::InvalidData("MMB index buffer size overflow".to_string())
    })?;

    let s0_slice = slice_checked(data, s0_off, s0_len, "MMB vertex stream 0")?;
    let s1_slice = if s1_len > 0 {
        slice_checked(data, s1_off, s1_len, "MMB vertex stream 1")?
    } else {
        &[]
    };
    let idx_slice = slice_checked(data, idx_off, idx_len, "MMB index buffer")?;

    let mut indices = Vec::with_capacity(icount);
    if raw.index_type == 1 {
        for c in idx_slice.chunks_exact(4) {
            indices.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        }
    } else {
        for c in idx_slice.chunks_exact(2) {
            indices.push(u16::from_le_bytes([c[0], c[1]]) as u32);
        }
    }

    let has_weights_attr = raw.attrs0.iter().chain(&raw.attrs1).any(|a| a.kind == 2);
    let has_joints_attr = raw.attrs0.iter().chain(&raw.attrs1).any(|a| a.kind == 3);
    let has_normals_attr = raw.attrs0.iter().chain(&raw.attrs1).any(|a| a.kind == 4);
    let has_colors_attr = raw.attrs0.iter().chain(&raw.attrs1).any(|a| a.kind == 8);
    let max_uv_chan = raw
        .attrs0
        .iter()
        .chain(&raw.attrs1)
        .filter(|a| a.kind == 7)
        .map(|a| a.channel() as usize + 1)
        .max()
        .unwrap_or(0);

    let mut bufs = VertexBuffers {
        positions: vec![[0.0; 3]; vcount],
        normals: if has_normals_attr {
            vec![[0.0, 0.0, 1.0]; vcount]
        } else {
            Vec::new()
        },
        uv_channels: vec![vec![[0.0; 2]; vcount]; max_uv_chan],
        colors: if has_colors_attr {
            vec![[255; 4]; vcount]
        } else {
            Vec::new()
        },
        bone_indices: if has_joints_attr {
            vec![[0; 4]; vcount]
        } else {
            Vec::new()
        },
        bone_weights: if has_joints_attr || has_weights_attr {
            vec![[0.0; 4]; vcount]
        } else {
            Vec::new()
        },
    };

    decode_attr_list(
        &raw.attrs0,
        vcount,
        s0_slice,
        s0_stride,
        s1_slice,
        s1_stride,
        &raw.uv_scales,
        &raw.bone_palette,
        has_weights_attr,
        &mut bufs,
    )?;

    if !raw.attrs1.is_empty() && raw.ext_streams.first().is_some_and(|e| e.len() >= 6) {
        let ext = &raw.ext_streams[0];
        let alt_off = ext[4] as usize;
        let alt_len = ext[5] as usize;
        let alt_stride = if vcount > 0 { alt_len / vcount } else { 0 };
        let alt_slice = slice_checked(data, alt_off, alt_len, "MMB alt vertex stream")?;
        decode_attr_list(
            &raw.attrs1,
            vcount,
            alt_slice,
            alt_stride,
            s1_slice,
            s1_stride,
            &raw.uv_scales,
            &raw.bone_palette,
            has_weights_attr,
            &mut bufs,
        )?;
    }

    let bounds = BoundingBox3::from_points(&bufs.positions);
    let uv_bounds: Vec<UvBounds> = bufs
        .uv_channels
        .iter()
        .enumerate()
        .filter_map(|(ch, uvs)| UvBounds::from_uvs(ch as u8, uvs))
        .collect();

    let metadata = MeshMetadata {
        name: raw.name.clone(),
        vertex_count: vcount,
        triangle_count: indices.len() / 3,
        lod_count: lod_summaries.len(),
        lods: lod_summaries,
        bone_palette_len: raw.bone_palette.len(),
        uv_channel_count: bufs.uv_channels.len(),
        uv_scales: raw.uv_scales.clone(),
        has_normals: has_normals_attr,
        has_vertex_colors: has_colors_attr,
        has_skinning: has_joints_attr,
        bounds,
        uv_bounds,
    };

    Ok(DecodedMesh {
        metadata,
        positions: bufs.positions,
        normals: bufs.normals,
        uv_channels: bufs.uv_channels,
        colors: bufs.colors,
        bone_indices: bufs.bone_indices,
        bone_weights: bufs.bone_weights,
        indices,
    })
}

struct VertexBuffers {
    positions: Vec<[f32; 3]>,
    normals: Vec<[f32; 3]>,
    uv_channels: Vec<Vec<[f32; 2]>>,
    colors: Vec<[u8; 4]>,
    bone_indices: Vec<[u16; 4]>,
    bone_weights: Vec<[f32; 4]>,
}

#[allow(clippy::too_many_arguments)]
fn decode_attr_list(
    attrs: &[AttrDesc],
    vcount: usize,
    s0: &[u8],
    s0_stride: usize,
    s1: &[u8],
    s1_stride: usize,
    uv_scales: &[f32],
    bone_palette: &[u16],
    has_weights: bool,
    out: &mut VertexBuffers,
) -> Result<(), FormatError> {
    let mut off0 = 0usize;
    let mut off1 = 0usize;

    for &attr in attrs {
        let (stream, stride, attr_off) = if attr.is_secondary_stream() {
            (s1, s1_stride, &mut off1)
        } else {
            (s0, s0_stride, &mut off0)
        };
        let start = *attr_off;
        let advance = match attr.kind {
            0 => decode_positions(attr, stream, stride, start, vcount, &mut out.positions)?,
            1 => {
                if attr.format == 0x0B {
                    8
                } else {
                    12
                }
            }
            2 => decode_bone_weights(attr, stream, stride, start, vcount, &mut out.bone_weights)?,
            3 => decode_bone_indices(
                attr,
                stream,
                stride,
                start,
                vcount,
                bone_palette,
                has_weights,
                &mut out.bone_indices,
                &mut out.bone_weights,
            )?,
            4 => decode_normals(attr, stream, stride, start, vcount, &mut out.normals)?,
            5 => {
                if attr.format == 5 {
                    16
                } else {
                    4
                }
            }
            6 | 9 => 0,
            7 => decode_uvs(
                attr,
                stream,
                stride,
                start,
                vcount,
                uv_scales,
                &mut out.uv_channels,
            )?,
            8 => decode_colors(stream, stride, start, vcount, &mut out.colors)?,
            10 => 4,
            _ => 0,
        };
        *attr_off = attr_off.checked_add(advance).ok_or_else(|| {
            FormatError::InvalidData("MMB vertex attribute offset overflow".to_string())
        })?;
    }
    Ok(())
}

fn vertex_slice<'a>(
    stream: &'a [u8],
    index: usize,
    stride: usize,
    start: usize,
    len: usize,
    ctx: &'static str,
) -> Result<&'a [u8], FormatError> {
    let offset = index
        .checked_mul(stride)
        .and_then(|base| base.checked_add(start))
        .ok_or_else(|| FormatError::InvalidData(format!("{ctx}: vertex offset overflow")))?;
    slice_checked(stream, offset, len, ctx)
}

fn decode_positions(
    attr: AttrDesc,
    stream: &[u8],
    stride: usize,
    start: usize,
    vcount: usize,
    positions: &mut [[f32; 3]],
) -> Result<usize, FormatError> {
    if attr.format == 0x0B {
        for (i, dst) in positions.iter_mut().enumerate().take(vcount) {
            let b = vertex_slice(stream, i, stride, start, 8, "MMB pos i16x4")?;
            let x = i16::from_le_bytes([b[0], b[1]]) as f32;
            let y = i16::from_le_bytes([b[2], b[3]]) as f32;
            let z = i16::from_le_bytes([b[4], b[5]]) as f32;
            let scale = (u16::from_le_bytes([b[6], b[7]]) as f32) * POS_I16_SCALE;
            *dst = [z * scale, -x * scale, y * scale];
        }
        Ok(8)
    } else {
        for (i, dst) in positions.iter_mut().enumerate().take(vcount) {
            let b = vertex_slice(stream, i, stride, start, 12, "MMB pos f32x3")?;
            let x = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let y = f32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            let z = f32::from_le_bytes([b[8], b[9], b[10], b[11]]);
            *dst = [z, -x, y];
        }
        Ok(12)
    }
}

fn decode_normals(
    attr: AttrDesc,
    stream: &[u8],
    stride: usize,
    start: usize,
    vcount: usize,
    normals: &mut [[f32; 3]],
) -> Result<usize, FormatError> {
    let elem_bytes = match attr.format {
        0x06 => 12,
        0xFF => 2,
        _ => 4,
    };
    if attr.format == 0xFF {
        return Ok(elem_bytes);
    }
    for (i, dst) in normals.iter_mut().enumerate().take(vcount) {
        let b = vertex_slice(stream, i, stride, start, elem_bytes, "MMB normal")?;
        let (nx, ny, nz) = match attr.format {
            0x06 => {
                let x = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let y = f32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let z = f32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                (z, -x, y)
            }
            0x0E => {
                let x = (b[0] as f32 / 255.0) * 2.0 - 1.0;
                let y = (b[1] as f32 / 255.0) * 2.0 - 1.0;
                let z = (b[2] as f32 / 255.0) * 2.0 - 1.0;
                (z, -x, y)
            }
            _ => {
                let x = (b[0] as i8 as f32) / 127.0;
                let y = (b[1] as i8 as f32) / 127.0;
                let z = (b[2] as i8 as f32) / 127.0;
                (z, -x, y)
            }
        };
        let len = (nx * nx + ny * ny + nz * nz).sqrt();
        *dst = if len > NORM_EPS {
            [nx / len, ny / len, nz / len]
        } else {
            [0.0, 0.0, 1.0]
        };
    }
    Ok(elem_bytes)
}

fn decode_uvs(
    attr: AttrDesc,
    stream: &[u8],
    stride: usize,
    start: usize,
    vcount: usize,
    uv_scales: &[f32],
    uv_channels: &mut [Vec<[f32; 2]>],
) -> Result<usize, FormatError> {
    let ch = attr.channel() as usize;
    if attr.format == 0x08 {
        if let Some(dst_chan) = uv_channels.get_mut(ch) {
            for (i, dst) in dst_chan.iter_mut().enumerate().take(vcount) {
                let b = vertex_slice(stream, i, stride, start, 8, "MMB uv f32x2")?;
                *dst = [
                    f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                    f32::from_le_bytes([b[4], b[5], b[6], b[7]]),
                ];
            }
        }
        Ok(8)
    } else {
        let div = uv_scales
            .get(ch)
            .copied()
            .filter(|&s| s > 0.0)
            .unwrap_or(UV_I16_DIV);
        if let Some(dst_chan) = uv_channels.get_mut(ch) {
            for (i, dst) in dst_chan.iter_mut().enumerate().take(vcount) {
                let b = vertex_slice(stream, i, stride, start, 4, "MMB uv i16x2")?;
                let u = i16::from_le_bytes([b[0], b[1]]) as f32;
                let v = i16::from_le_bytes([b[2], b[3]]) as f32;
                *dst = [u / div, v / div];
            }
        }
        Ok(4)
    }
}

fn decode_colors(
    stream: &[u8],
    stride: usize,
    start: usize,
    vcount: usize,
    colors: &mut [[u8; 4]],
) -> Result<usize, FormatError> {
    for (i, dst) in colors.iter_mut().enumerate().take(vcount) {
        let b = vertex_slice(stream, i, stride, start, 4, "MMB vertex color")?;
        *dst = [b[0], b[1], b[2], b[3]];
    }
    Ok(4)
}

fn decode_bone_weights(
    attr: AttrDesc,
    stream: &[u8],
    stride: usize,
    start: usize,
    vcount: usize,
    bone_weights: &mut [[f32; 4]],
) -> Result<usize, FormatError> {
    let second_group = (attr.idx_and_stream & 1) != 0;
    let is_two_i16 = attr.format == 0x13 && (attr.idx_and_stream & 3) == 0;
    let elem_bytes = match attr.format {
        0x0B => 8,
        0x13 if is_two_i16 => 4,
        0x13 => 8,
        _ => 4,
    };
    if second_group {
        // Keep primary 4 influences for standard glTF JOINTS_0/WEIGHTS_0 while advancing stream offset.
        return Ok(elem_bytes);
    }
    for (i, dst) in bone_weights.iter_mut().enumerate().take(vcount) {
        let b = vertex_slice(stream, i, stride, start, elem_bytes, "MMB bone weights")?;
        *dst = match attr.format {
            0x13 if is_two_i16 => [
                (i16::from_le_bytes([b[0], b[1]]) as f32) / 32767.0,
                (i16::from_le_bytes([b[2], b[3]]) as f32) / 32767.0,
                0.0,
                0.0,
            ],
            0x0B | 0x13 => [
                (i16::from_le_bytes([b[0], b[1]]) as f32) / 32767.0,
                (i16::from_le_bytes([b[2], b[3]]) as f32) / 32767.0,
                (i16::from_le_bytes([b[4], b[5]]) as f32) / 32767.0,
                (i16::from_le_bytes([b[6], b[7]]) as f32) / 32767.0,
            ],
            _ => [
                b[0] as f32 / 255.0,
                b[1] as f32 / 255.0,
                b[2] as f32 / 255.0,
                b[3] as f32 / 255.0,
            ],
        };
    }
    Ok(elem_bytes)
}

#[allow(clippy::too_many_arguments)]
fn decode_bone_indices(
    attr: AttrDesc,
    stream: &[u8],
    stride: usize,
    start: usize,
    vcount: usize,
    palette: &[u16],
    has_weights: bool,
    bone_indices: &mut [[u16; 4]],
    bone_weights: &mut [[f32; 4]],
) -> Result<usize, FormatError> {
    let second_group = (attr.idx_and_stream & 1) != 0;
    let two_u16 = attr.format == 0x12 && (attr.idx_and_stream & 3) == 0;
    let elem_bytes = match attr.format {
        0x3C => 8,
        0x12 if two_u16 => 4,
        0x12 => 8,
        _ => 4,
    };
    if second_group {
        return Ok(elem_bytes);
    }
    let remap = |raw: u16| -> u16 {
        palette.get(raw as usize).copied().unwrap_or(raw)
    };
    for i in 0..vcount {
        let b = vertex_slice(stream, i, stride, start, elem_bytes, "MMB bone indices")?;
        let raw = match attr.format {
            0x12 if two_u16 => [
                u16::from_le_bytes([b[0], b[1]]),
                u16::from_le_bytes([b[2], b[3]]),
                0,
                0,
            ],
            0x3C | 0x12 => [
                u16::from_le_bytes([b[0], b[1]]),
                u16::from_le_bytes([b[2], b[3]]),
                u16::from_le_bytes([b[4], b[5]]),
                u16::from_le_bytes([b[6], b[7]]),
            ],
            _ => [b[0] as u16, b[1] as u16, b[2] as u16, b[3] as u16],
        };
        if has_weights {
            bone_indices[i] = [remap(raw[0]), remap(raw[1]), remap(raw[2]), remap(raw[3])];
        } else {
            bone_indices[i] = [remap(raw[0]), 0, 0, 0];
            bone_weights[i] = [1.0, 0.0, 0.0, 0.0];
        }
    }
    Ok(elem_bytes)
}

fn slice_checked<'a>(
    buf: &'a [u8],
    offset: usize,
    len: usize,
    ctx: &'static str,
) -> Result<&'a [u8], FormatError> {
    let end = offset.checked_add(len).ok_or_else(|| {
        FormatError::InvalidData(format!("{ctx}: offset overflow ({offset} + {len})"))
    })?;
    if end > buf.len() {
        return Err(FormatError::Truncated {
            context: ctx,
            needed: end,
            available: buf.len(),
        });
    }
    Ok(&buf[offset..end])
}

const MAT4_IDENTITY: [f32; 16] = [
    1.0, 0.0, 0.0, 0.0,
    0.0, 1.0, 0.0, 0.0,
    0.0, 0.0, 1.0, 0.0,
    0.0, 0.0, 0.0, 1.0,
];

// Rotation matrix mapping Snowdrop row-vectors (x, y, z) to (+z, -x, +y).
const SWIZZLE_P: [f32; 16] = [
    0.0, -1.0, 0.0, 0.0,
    0.0,  0.0, 1.0, 0.0,
    1.0,  0.0, 0.0, 0.0,
    0.0,  0.0, 0.0, 1.0,
];

const SWIZZLE_P_T: [f32; 16] = [
     0.0, 0.0, 1.0, 0.0,
    -1.0, 0.0, 0.0, 0.0,
     0.0, 1.0, 0.0, 0.0,
     0.0, 0.0, 0.0, 1.0,
];

fn swizzle_bind_matrix(raw: &[f32; 16]) -> [f32; 16] {
    mat4_mul_row(&mat4_mul_row(&SWIZZLE_P_T, raw), &SWIZZLE_P)
}

fn mat4_mul_row(a: &[f32; 16], b: &[f32; 16]) -> [f32; 16] {
    let mut out = [0.0f32; 16];
    for r in 0..4 {
        for c in 0..4 {
            out[r * 4 + c] = a[r * 4] * b[c]
                + a[r * 4 + 1] * b[4 + c]
                + a[r * 4 + 2] * b[8 + c]
                + a[r * 4 + 3] * b[12 + c];
        }
    }
    out
}

fn decompose_matrix_trs(m: &[f32; 16]) -> BoneTransform {
    let translation = [m[12], m[13], m[14]];
    let mut r0 = [m[0], m[1], m[2]];
    let mut r1 = [m[4], m[5], m[6]];
    let mut r2 = [m[8], m[9], m[10]];

    let mut sx = vec3_len(r0);
    let sy = vec3_len(r1);
    let sz = vec3_len(r2);

    if sx > NORM_EPS {
        r0 = [r0[0] / sx, r0[1] / sx, r0[2] / sx];
    } else {
        r0 = [1.0, 0.0, 0.0];
        sx = 1.0;
    }
    if sy > NORM_EPS {
        r1 = [r1[0] / sy, r1[1] / sy, r1[2] / sy];
    } else {
        r1 = [0.0, 1.0, 0.0];
    }
    if sz > NORM_EPS {
        r2 = [r2[0] / sz, r2[1] / sz, r2[2] / sz];
    } else {
        r2 = [0.0, 0.0, 1.0];
    }

    let det = r0[0] * (r1[1] * r2[2] - r1[2] * r2[1])
        - r0[1] * (r1[0] * r2[2] - r1[2] * r2[0])
        + r0[2] * (r1[0] * r2[1] - r1[1] * r2[0]);
    if det < 0.0 {
        sx = -sx;
        r0 = [-r0[0], -r0[1], -r0[2]];
    }

    // Transpose to column-vector rotation so quaternion matches glTF conventions.
    let c00 = r0[0];
    let c01 = r1[0];
    let c02 = r2[0];
    let c10 = r0[1];
    let c11 = r1[1];
    let c12 = r2[1];
    let c20 = r0[2];
    let c21 = r1[2];
    let c22 = r2[2];

    let trace = c00 + c11 + c22;
    let mut q = if trace > 0.0 {
        let s = (trace + 1.0).sqrt() * 2.0;
        [(c21 - c12) / s, (c02 - c20) / s, (c10 - c01) / s, 0.25 * s]
    } else if c00 > c11 && c00 > c22 {
        let s = (1.0 + c00 - c11 - c22).sqrt() * 2.0;
        [0.25 * s, (c01 + c10) / s, (c02 + c20) / s, (c21 - c12) / s]
    } else if c11 > c22 {
        let s = (1.0 + c11 - c00 - c22).sqrt() * 2.0;
        [(c01 + c10) / s, 0.25 * s, (c12 + c21) / s, (c02 - c20) / s]
    } else {
        let s = (1.0 + c22 - c00 - c11).sqrt() * 2.0;
        [(c02 + c20) / s, (c12 + c21) / s, 0.25 * s, (c10 - c01) / s]
    };
    let qlen = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
    if qlen > NORM_EPS {
        for x in &mut q {
            *x /= qlen;
        }
    } else {
        q = [0.0, 0.0, 0.0, 1.0];
    }

    BoneTransform {
        translation,
        rotation_quat: q,
        scale: [sx, if sy > NORM_EPS { sy } else { 1.0 }, if sz > NORM_EPS { sz } else { 1.0 }],
        bind_matrix: *m,
    }
}

fn mat4_invert_affine(m: &[f32; 16]) -> [f32; 16] {
    let a00 = m[0];
    let a01 = m[1];
    let a02 = m[2];
    let a10 = m[4];
    let a11 = m[5];
    let a12 = m[6];
    let a20 = m[8];
    let a21 = m[9];
    let a22 = m[10];

    let c00 = a11 * a22 - a12 * a21;
    let c01 = -(a10 * a22 - a12 * a20);
    let c02 = a10 * a21 - a11 * a20;
    let det = a00 * c00 + a01 * c01 + a02 * c02;
    if det.abs() <= NORM_EPS {
        return MAT4_IDENTITY;
    }
    let inv_det = 1.0 / det;
    let r00 = c00 * inv_det;
    let r01 = (-(a01 * a22 - a02 * a21)) * inv_det;
    let r02 = (a01 * a12 - a02 * a11) * inv_det;
    let r10 = c01 * inv_det;
    let r11 = (a00 * a22 - a02 * a20) * inv_det;
    let r12 = (-(a00 * a12 - a02 * a10)) * inv_det;
    let r20 = c02 * inv_det;
    let r21 = (-(a00 * a21 - a01 * a20)) * inv_det;
    let r22 = (a00 * a11 - a01 * a10) * inv_det;

    let tx = m[12];
    let ty = m[13];
    let tz = m[14];
    let itx = -(tx * r00 + ty * r10 + tz * r20);
    let ity = -(tx * r01 + ty * r11 + tz * r21);
    let itz = -(tx * r02 + ty * r12 + tz * r22);

    [
        r00, r01, r02, 0.0,
        r10, r11, r12, 0.0,
        r20, r21, r22, 0.0,
        itx, ity, itz, 1.0,
    ]
}

fn vec3_len(v: [f32; 3]) -> f32 {
    (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt()
}

fn sanitize_obj_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "mesh".to_string()
    } else {
        cleaned
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_swizzle_and_affine_inverse_roundtrip() {
        let mut raw = MAT4_IDENTITY;
        raw[12] = 2.0;
        raw[13] = 3.0;
        raw[14] = 5.0;
        let swiz = swizzle_bind_matrix(&raw);
        let trs = decompose_matrix_trs(&swiz);
        assert!((trs.translation()[0] - 5.0).abs() < 1e-6);
        assert!((trs.translation()[1] + 2.0).abs() < 1e-6);
        assert!((trs.translation()[2] - 3.0).abs() < 1e-6);

        let inv = mat4_invert_affine(&swiz);
        let prod = mat4_mul_row(&swiz, &inv);
        for i in 0..16 {
            assert!(
                (prod[i] - MAT4_IDENTITY[i]).abs() < 1e-5,
                "mismatch at {i}: {}",
                prod[i]
            );
        }
    }

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }
}
