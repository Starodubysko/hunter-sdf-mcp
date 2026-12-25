use std::io::Cursor;

use hunter_mcp::formats::{
    convert_to_dds, decode_rgba8, detect_format, export_gltf_embedded, export_obj,
    export_png_preview, export_skeleton_json, inspect_material, inspect_texture, parse_model,
    BinaryValueFormat, BinaryValueNode, DetectedAssetFormat, FormatError, TextureContainerKind,
};
use hunter_mcp::sdf::{discover_tocs, ArchiveOptions, SdfArchive};

fn build_synthetic_stf2_rgba8(width: u32, height: u32, trailing_bytes: usize) -> Vec<u8> {
    let mut out = vec![0u8; 0x4C];
    out[..4].copy_from_slice(b"STF\x02");

    // 0x0E = R8G8B8A8_UNORM (DXGI 28), 2D (dim_type=1), array=1, mips=1.
    let q: u64 = 0x0E
        | (1u64 << 8)
        | ((width as u64 & 0x7FFF) << 10)
        | ((height as u64 & 0x7FFF) << 25)
        | (1u64 << 40)
        | (1u64 << 56);
    out[4..12].copy_from_slice(&q.to_le_bytes());

    for y in 0..height {
        for x in 0..width {
            let r = ((x * 255) / width.max(1)) as u8;
            let g = ((y * 255) / height.max(1)) as u8;
            let b = 128u8;
            let a = 255u8;
            out.extend_from_slice(&[r.max(1), g.max(1), b, a]);
        }
    }

    out.extend(std::iter::repeat_n(0xAAu8, trailing_bytes));
    out
}

fn push_bv2_uvarint(buf: &mut Vec<u8>, v: u32) {
    if v < 64 {
        buf.push((v << 2) as u8);
    } else if v < 16_384 {
        let encoded = ((v << 2) | 1) as u16;
        buf.extend_from_slice(&encoded.to_le_bytes());
    } else {
        buf.push(3);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn push_bv2_svarint(buf: &mut Vec<u8>, v: i32) {
    buf.push(3);
    buf.extend_from_slice(&v.to_le_bytes());
}

fn build_synthetic_bv2_material() -> Vec<u8> {
    let strings = [
        "shaderFile",
        "snowdrop/shaders/test_surface.mshader",
        "Parent",
        "snowdrop/materials/base_surface.mmaterial",
        "AlphaTest",
        "Type",
    ];

    // Table node: arr_len=0, map_len=4, 4 string keys, 4 values.
    let ints: Vec<i32> = vec![
        0,             // arr_len
        4,             // map_len
        2,             // shaderFile (string 0)
        (2 << 3) | 2,  // Parent
        (4 << 3) | 2,  // AlphaTest
        (5 << 3) | 2,  // Type
        (1 << 3) | 2,  // shader path
        (3 << 3) | 2,  // parent path
        (2 << 2) | 3,  // Bool(true)
        2 << 2,        // Int(2)
    ];

    let mut out = Vec::new();
    out.extend_from_slice(b"\xffBV2");
    push_bv2_uvarint(&mut out, 4); // version
    push_bv2_uvarint(&mut out, strings.len() as u32);
    push_bv2_uvarint(&mut out, 1); // node_count
    push_bv2_uvarint(&mut out, 0); // reserved_a
    push_bv2_uvarint(&mut out, ints.len() as u32);
    push_bv2_uvarint(&mut out, 0); // reserved_b

    for s in &strings {
        push_bv2_uvarint(&mut out, (s.len() as u32) << 1);
    }
    for s in &strings {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    for &val in &ints {
        push_bv2_svarint(&mut out, val);
    }

    // Node 0: table tag 0 (raw_tag shifted left by 1).
    push_bv2_uvarint(&mut out, 0);
    out
}

#[test]
fn synthetic_stf2_dds_prefixed_and_png_roundtrip() {
    let raw = build_synthetic_stf2_rgba8(16, 16, 20);
    assert_eq!(detect_format(&raw), DetectedAssetFormat::Texture);

    let meta = inspect_texture(&raw).expect("inspect synthetic STF2");
    assert_eq!(meta.container_kind(), TextureContainerKind::Stf2);
    assert_eq!(meta.width(), 16);
    assert_eq!(meta.height(), 16);
    assert_eq!(meta.depth(), 1);
    assert_eq!(meta.array_size(), 1);
    assert_eq!(meta.mip_count(), 1);
    assert_eq!(meta.dxgi_format(), 28);
    assert_eq!(meta.dxgi_name(), "R8G8B8A8_UNORM");
    assert!(!meta.is_srgb());
    assert!(!meta.is_block_compressed());
    assert_eq!(meta.trailing_metadata_bytes(), 20);

    let dds = convert_to_dds(&raw).expect("convert STF2 -> DDS");
    assert_eq!(&dds[..4], b"DDS ");
    assert_eq!(&dds[84..88], b"DX10");

    let dds_meta = inspect_texture(&dds).expect("inspect converted DDS");
    assert_eq!(dds_meta.container_kind(), TextureContainerKind::Dds);
    assert_eq!(dds_meta.width(), 16);
    assert_eq!(dds_meta.height(), 16);
    assert_eq!(dds_meta.dxgi_format(), 28);

    let mut prefixed = vec![0u8; 0x20];
    prefixed.extend_from_slice(&dds);
    assert_eq!(detect_format(&prefixed), DetectedAssetFormat::Texture);
    let pref_meta = inspect_texture(&prefixed).expect("inspect 0x20-prefixed DDS");
    assert_eq!(pref_meta.container_kind(), TextureContainerKind::DdsPrefixed);
    assert_eq!(convert_to_dds(&prefixed).expect("strip 0x20 prefix"), dds);

    let decoded = decode_rgba8(&raw).expect("decode RGBA8");
    assert_eq!(decoded.width(), 16);
    assert_eq!(decoded.height(), 16);
    assert_eq!(decoded.rgba().len(), 16 * 16 * 4);
    let stats = decoded.channel_stats();
    assert!((stats.r_nonzero_ratio() - 1.0).abs() < 1e-6);
    assert!((stats.a_nonzero_ratio() - 1.0).abs() < 1e-6);

    let (png_bytes, png_meta, png_stats) =
        export_png_preview(&raw, Some(8)).expect("export 8px PNG preview");
    assert_eq!(png_meta.width(), 16);
    assert_eq!(png_stats, stats);

    let decoder = png::Decoder::new(Cursor::new(&png_bytes));
    let mut reader = decoder.read_info().expect("read PNG header");
    assert_eq!(reader.info().width, 8);
    assert_eq!(reader.info().height, 8);
    let mut out_buf = vec![0u8; reader.output_buffer_size().expect("png buf size")];
    let frame = reader.next_frame(&mut out_buf).expect("decode PNG frame");
    assert_eq!(frame.width, 8);
    assert_eq!(frame.height, 8);
}

#[test]
fn synthetic_bv2_material_and_format_detection() {
    let raw = build_synthetic_bv2_material();
    assert_eq!(detect_format(&raw), DetectedAssetFormat::Material);

    let info = inspect_material(&raw).expect("inspect synthetic BV2 material");
    assert_eq!(info.format(), BinaryValueFormat::Bv2);
    assert_eq!(info.version(), Some(4));
    assert_eq!(
        info.shader_file(),
        Some("snowdrop/shaders/test_surface.mshader")
    );
    assert_eq!(
        info.parent(),
        Some("snowdrop/materials/base_surface.mmaterial")
    );
    assert_eq!(
        info.properties().get("AlphaTest"),
        Some(&BinaryValueNode::Bool(true))
    );
    assert_eq!(
        info.properties().get("Type"),
        Some(&BinaryValueNode::Int(2))
    );

    let serialized = serde_json::to_value(&info).expect("serialize MaterialInfo");
    assert_eq!(serialized["format"], "bv2");
    assert_eq!(serialized["version"], 4);

    assert_eq!(
        detect_format(b"hello world\nsecond line\n"),
        DetectedAssetFormat::Text
    );
    assert_eq!(
        detect_format(&[0x00, 0xFF, 0x01, 0x02]),
        DetectedAssetFormat::Binary
    );
}

fn build_synthetic_stf2_array(
    width: u32,
    height: u32,
    array_size: u32,
    mip_count: u32,
) -> (Vec<u8>, Vec<Vec<Vec<u8>>>) {
    // 0x0E = R8G8B8A8_UNORM (4 bytes/pixel, 1x1 block).
    let mut out = vec![0u8; 0x4C];
    out[..4].copy_from_slice(b"STF\x02");
    let q: u64 = 0x0E
        | (1u64 << 8)
        | ((width as u64 & 0x7FFF) << 10)
        | ((height as u64 & 0x7FFF) << 25)
        | ((array_size as u64 & 0x7FF) << 40)
        | ((mip_count as u64 & 0xF) << 56);
    out[4..12].copy_from_slice(&q.to_le_bytes());

    let mut expected: Vec<Vec<Vec<u8>>> = (0..array_size)
        .map(|_| vec![Vec::new(); mip_count as usize])
        .collect();

    // STF stores mips smallest-to-largest, each containing all array elements consecutively.
    for mip in (0..mip_count).rev() {
        let mw = (width >> mip).max(1);
        let mh = (height >> mip).max(1);
        let slice_len = (mw * mh * 4) as usize;
        let total = slice_len * array_size as usize;
        if total >= 0x1000 && (out.len() & 0xF) != 0xC {
            let align_rem = (out.len() + 4) & 0xF;
            let aligned = out.len() - align_rem + 0x10;
            out.resize(aligned, 0);
        }
        for elem in 0..array_size {
            let tag = ((elem + 1) * 16 + mip) as u8;
            let slice = vec![tag; slice_len];
            out.extend_from_slice(&slice);
            expected[elem as usize][mip as usize] = slice;
        }
    }
    (out, expected)
}

fn build_synthetic_dds_dx10(
    width: u32,
    height: u32,
    mip_count: u32,
    array_size: u32,
    misc_flag: u32,
    pixel_len: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DDS ");
    out.extend_from_slice(&124u32.to_le_bytes()); // dwSize
    out.extend_from_slice(&(0x1u32 | 0x2 | 0x4 | 0x1000 | 0x20000).to_le_bytes()); // dwFlags
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&(width * height * 4).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // depth
    out.extend_from_slice(&mip_count.to_le_bytes());
    out.resize(out.len() + 44, 0);
    out.extend_from_slice(&32u32.to_le_bytes()); // ddspf.dwSize
    out.extend_from_slice(&4u32.to_le_bytes()); // DDPF_FOURCC
    out.extend_from_slice(b"DX10");
    out.resize(out.len() + 20, 0);
    out.extend_from_slice(&0x1000u32.to_le_bytes()); // caps1
    out.resize(out.len() + 16, 0); // caps2..reserved2
    // DX10 header
    out.extend_from_slice(&28u32.to_le_bytes()); // R8G8B8A8_UNORM
    out.extend_from_slice(&3u32.to_le_bytes()); // TEXTURE2D
    out.extend_from_slice(&misc_flag.to_le_bytes());
    out.extend_from_slice(&array_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.resize(out.len() + pixel_len, 0x55);
    out
}

#[test]
fn stf2_multi_element_multi_mip_exports_element_major_dds() {
    let (stf, expected) = build_synthetic_stf2_array(4, 4, 2, 3);
    let meta = inspect_texture(&stf).expect("inspect STF2 array");
    assert_eq!(meta.array_size(), 2);
    assert_eq!(meta.mip_count(), 3);

    let dds = convert_to_dds(&stf).expect("convert STF2 array to DDS");
    let dds_meta = inspect_texture(&dds).expect("inspect converted DDS array");
    assert_eq!(dds_meta.array_size(), 2);
    assert_eq!(dds_meta.mip_count(), 3);
    // mip0 pitchOrLinearSize must be single surface (4*4*4 = 64), not multiplied by array_size.
    assert_eq!(u32::from_le_bytes(dds[20..24].try_into().unwrap()), 64);

    let mut expected_pixels = Vec::new();
    for elem in &expected {
        for mip in elem {
            expected_pixels.extend_from_slice(mip);
        }
    }
    assert_eq!(&dds[148..], expected_pixels.as_slice());
}

#[test]
fn dds_rejects_truncated_mips_arrays_and_handles_dx10_cubemap_arrays() {
    // 4x4 RGBA8: mip0=64, mip1=16, mip2=4 => 84 bytes per element.
    let truncated_mip = build_synthetic_dds_dx10(4, 4, 3, 1, 0, 64);
    assert!(matches!(
        inspect_texture(&truncated_mip),
        Err(FormatError::Truncated { .. })
    ));

    let truncated_arr = build_synthetic_dds_dx10(4, 4, 1, 2, 0, 64);
    assert!(matches!(
        inspect_texture(&truncated_arr),
        Err(FormatError::Truncated { .. })
    ));

    // DX10 cubemap array: arraySize=2 with TEXTURECUBE (0x4) => 12 faces of 2x2 RGBA8 (16 B each = 192 B).
    let truncated_cube_arr = build_synthetic_dds_dx10(2, 2, 1, 2, 0x4, 6 * 16);
    assert!(matches!(
        inspect_texture(&truncated_cube_arr),
        Err(FormatError::Truncated { .. })
    ));

    let full_cube_arr = build_synthetic_dds_dx10(2, 2, 1, 2, 0x4, 12 * 16);
    let meta = inspect_texture(&full_cube_arr).expect("valid cubemap array");
    assert_eq!(meta.array_size(), 12);
}

fn identity_mat() -> [f32; 16] {
    [
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ]
}

struct SynthMesh<'a> {
    name: &'a str,
    verts: &'a [[f32; 3]],
    indices: &'a [u16],
    attr_kind: u8,
}

fn build_synthetic_mmb_v15(bones: &[(&str, i16)], mesh: Option<SynthMesh<'_>>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"MMB");
    out.push(15); // version 15
    out.extend_from_slice(&0u32.to_le_bytes()); // header_bytes
    out.extend_from_slice(&0u32.to_le_bytes()); // hash
    out.extend_from_slice(&(bones.len() as u32).to_le_bytes());

    let id = identity_mat();
    for &(name, parent) in bones {
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        for f in id {
            out.extend_from_slice(&f.to_le_bytes());
        }
        out.extend_from_slice(&parent.to_le_bytes());
    }

    match mesh {
        None => {
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        Some(SynthMesh {
            name,
            verts,
            indices,
            attr_kind,
        }) => {
            out.extend_from_slice(&1u32.to_le_bytes()); // mesh_count
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.resize(out.len() + 0x30, 0); // bounds
            out.push(0); // mesh flag
            // attrs0: 1 attribute (f32x3 position or custom kind for negative test)
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&0x06u16.to_le_bytes()); // format
            out.push(attr_kind);
            out.push(0); // primary stream, ch 0
            out.extend_from_slice(&0u16.to_le_bytes()); // pal_cnt
            out.push(0); // ext_flag (v15)
            out.push(1); // lod_cnt
            out.extend_from_slice(&[0u8; 4]); // lod header pad

            let lod_patch = out.len();
            out.extend_from_slice(&(verts.len() as u32).to_le_bytes());
            out.extend_from_slice(&(indices.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // unk8
            out.extend_from_slice(&0u32.to_le_bytes()); // base_stream_off
            out.extend_from_slice(&0u32.to_le_bytes()); // stream1_rel_off
            let idx_rel = (verts.len() * 12) as u32;
            out.extend_from_slice(&idx_rel.to_le_bytes()); // index_rel_off
            out.extend_from_slice(&0u32.to_le_bytes()); // stream0_abs_off patched below
            out.resize(out.len() + 8, 0); // tail_skip

            out.push(0); // c1
            out.resize(out.len() + 4, 0); // trailing pad
            out.push(0); // num_uv_scales
            out.extend_from_slice(&12u16.to_le_bytes()); // stride0
            out.extend_from_slice(&0u16.to_le_bytes()); // stride1
            out.extend_from_slice(&0u16.to_le_bytes()); // index_type = u16
            out.resize(out.len() + 14, 0); // tail

            let s0_abs = out.len() as u32;
            out[lod_patch + 24..lod_patch + 28].copy_from_slice(&s0_abs.to_le_bytes());
            for v in verts {
                for f in v {
                    out.extend_from_slice(&f.to_le_bytes());
                }
            }
            for &idx in indices {
                out.extend_from_slice(&idx.to_le_bytes());
            }
        }
    }
    out
}

#[test]
fn synthetic_mmb_end_to_end_and_validation() {
    let verts = [[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]];
    let valid_mmb = build_synthetic_mmb_v15(
        &[("root", -1), ("head", 0)],
        Some(SynthMesh {
            name: "tri",
            verts: &verts,
            indices: &[0, 1, 2],
            attr_kind: 0,
        }),
    );
    let model = parse_model(&valid_mmb).expect("parse valid MMB");
    assert_eq!(model.metadata().bone_count(), 2);
    assert_eq!(model.metadata().total_triangles(), 1);
    let obj = export_obj(&model);
    assert!(obj.contains("f 1 2 3"));
    let gltf: serde_json::Value =
        serde_json::from_str(&export_gltf_embedded(&model).expect("export glTF")).unwrap();
    assert_eq!(gltf["asset"]["version"], "2.0");
    assert!(gltf["buffers"][0]["byteLength"].as_u64().unwrap() > 0);
    let skel_json = export_skeleton_json(&model).expect("export skeleton JSON");
    assert!(skel_json.contains("\"head\""));

    // Out-of-range index rejected.
    let oob_idx = build_synthetic_mmb_v15(
        &[],
        Some(SynthMesh {
            name: "bad",
            verts: &verts,
            indices: &[0, 1, 9],
            attr_kind: 0,
        }),
    );
    assert!(matches!(
        parse_model(&oob_idx),
        Err(FormatError::InvalidData(_))
    ));

    // Incomplete triangle rejected.
    let incomplete_tri = build_synthetic_mmb_v15(
        &[],
        Some(SynthMesh {
            name: "bad",
            verts: &verts,
            indices: &[0, 1, 2, 0],
            attr_kind: 0,
        }),
    );
    assert!(matches!(
        parse_model(&incomplete_tri),
        Err(FormatError::InvalidData(_))
    ));

    // Unknown vertex attribute kind rejected.
    let unknown_attr = build_synthetic_mmb_v15(
        &[],
        Some(SynthMesh {
            name: "bad",
            verts: &verts,
            indices: &[0, 1, 2],
            attr_kind: 99,
        }),
    );
    assert!(matches!(
        parse_model(&unknown_attr),
        Err(FormatError::UnsupportedFormat(_))
    ));

    // Cyclic skeletons rejected (self-cycle and 2-node cycle).
    let self_cycle = build_synthetic_mmb_v15(&[("self", 0)], None);
    assert!(matches!(
        parse_model(&self_cycle),
        Err(FormatError::InvalidData(_))
    ));
    let two_cycle = build_synthetic_mmb_v15(&[("a", 1), ("b", 0)], None);
    assert!(matches!(
        parse_model(&two_cycle),
        Err(FormatError::InvalidData(_))
    ));

    // Skeleton-only model emits valid glTF without empty buffers/meshes/accessors/bufferViews.
    let skel_only_bytes = build_synthetic_mmb_v15(&[("root", -1), ("spine", 0)], None);
    let skel_only = parse_model(&skel_only_bytes).expect("parse skeleton-only MMB");
    let skel_gltf: serde_json::Value =
        serde_json::from_str(&export_gltf_embedded(&skel_only).expect("export skeleton-only glTF"))
            .unwrap();
    assert!(skel_gltf.get("nodes").is_some());
    assert!(skel_gltf.get("buffers").is_none());
    assert!(skel_gltf.get("bufferViews").is_none());
    assert!(skel_gltf.get("accessors").is_none());
    assert!(skel_gltf.get("meshes").is_none());

    // Deep non-cyclic bone chain (4000 bones) parses iteratively without stack overflow.
    let names: Vec<String> = (0..4000).map(|i| format!("b{i}")).collect();
    let deep_bones: Vec<(&str, i16)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), if i == 0 { -1 } else { (i - 1) as i16 }))
        .collect();
    let deep_mmb = build_synthetic_mmb_v15(&deep_bones, None);
    let deep = parse_model(&deep_mmb).expect("deep skeleton parses iteratively");
    assert_eq!(deep.metadata().bone_count(), 4000);
}

fn push_bvm_uvarint(buf: &mut Vec<u8>, v: u32) {
    if v < 64 {
        buf.push(v as u8);
    } else if v < 16_384 {
        buf.push(((v & 0x3F) | 0x40) as u8);
        buf.push((v >> 6) as u8);
    } else {
        buf.push(0xC0);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

#[test]
fn material_enforces_byte_budget_and_bv2_nesting_depth() {
    // BV2 string amplification bomb: one 100 KiB string referenced 1,000 times (~100 MiB > 64 MiB).
    let big_str = "A".repeat(100 * 1024);
    let mut ints = vec![1000i32, 0i32];
    ints.extend(std::iter::repeat_n(2i32, 1000)); // string index 0
    let mut bv2_bomb = Vec::new();
    bv2_bomb.extend_from_slice(b"\xffBV2");
    push_bv2_uvarint(&mut bv2_bomb, 4);
    push_bv2_uvarint(&mut bv2_bomb, 1); // str_count
    push_bv2_uvarint(&mut bv2_bomb, 1); // node_count
    push_bv2_uvarint(&mut bv2_bomb, 0);
    push_bv2_uvarint(&mut bv2_bomb, ints.len() as u32);
    push_bv2_uvarint(&mut bv2_bomb, 0);
    push_bv2_uvarint(&mut bv2_bomb, (big_str.len() as u32) << 1);
    bv2_bomb.extend_from_slice(big_str.as_bytes());
    bv2_bomb.push(0);
    for val in ints {
        push_bv2_svarint(&mut bv2_bomb, val);
    }
    push_bv2_uvarint(&mut bv2_bomb, 0); // table node
    assert!(matches!(
        inspect_material(&bv2_bomb),
        Err(FormatError::InvalidData(_))
    ));

    // BVM string amplification bomb: one 100 KiB string referenced 1,000 times.
    let mut bvm_bomb = Vec::new();
    bvm_bomb.extend_from_slice(b"\xffBVM");
    push_bvm_uvarint(&mut bvm_bomb, 1);
    push_bvm_uvarint(&mut bvm_bomb, big_str.len() as u32);
    bvm_bomb.extend_from_slice(big_str.as_bytes());
    push_bvm_uvarint(&mut bvm_bomb, 1); // table tag
    push_bvm_uvarint(&mut bvm_bomb, 1000); // arr_len
    push_bvm_uvarint(&mut bvm_bomb, 0); // map_len
    for _ in 0..1000 {
        push_bvm_uvarint(&mut bvm_bomb, 13); // string tag
        push_bvm_uvarint(&mut bvm_bomb, 0); // string index 0
    }
    assert!(matches!(
        inspect_material(&bvm_bomb),
        Err(FormatError::InvalidData(_))
    ));

    // BV2 nesting depth > 64 rejected.
    let depth = 70usize;
    let mut deep_ints = vec![0i32, 0i32]; // node 0: empty array
    for i in 1..depth {
        deep_ints.push(1); // arr_len = 1
        deep_ints.push(0); // map_len = 0
        deep_ints.push((((i - 1) as i32 + 3) << 2) | 3); // ref node (i - 1)
    }
    let mut bv2_deep = Vec::new();
    bv2_deep.extend_from_slice(b"\xffBV2");
    push_bv2_uvarint(&mut bv2_deep, 4);
    push_bv2_uvarint(&mut bv2_deep, 0); // str_count
    push_bv2_uvarint(&mut bv2_deep, depth as u32);
    push_bv2_uvarint(&mut bv2_deep, 0);
    push_bv2_uvarint(&mut bv2_deep, deep_ints.len() as u32);
    push_bv2_uvarint(&mut bv2_deep, 0);
    for val in deep_ints {
        push_bv2_svarint(&mut bv2_deep, val);
    }
    for _ in 0..depth {
        push_bv2_uvarint(&mut bv2_deep, 0);
    }
    assert!(matches!(
        inspect_material(&bv2_deep),
        Err(FormatError::InvalidData(_))
    ));
}

#[test]
#[ignore = "requires HUNTER_TEST_GAME_DIR or HUNTER_DEFAULT_GAME_DIR pointing to local Snowdrop archives"]
fn live_game_inspect_sample_texture_and_material() {
    let game_dir = std::env::var("HUNTER_TEST_GAME_DIR")
        .or_else(|_| std::env::var("HUNTER_DEFAULT_GAME_DIR"))
        .expect("set HUNTER_TEST_GAME_DIR or HUNTER_DEFAULT_GAME_DIR to run live-game tests");
    let tocs = discover_tocs(&game_dir).expect("discover_tocs");
    assert!(!tocs.is_empty());

    let archive = SdfArchive::open_with_options(&tocs[0], ArchiveOptions::new().with_disk_cache(true))
        .expect("open live toc");
    if let Some(tex) = archive
        .entries()
        .iter()
        .find(|e| e.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("dds")))
    {
        let raw = archive.read_raw(tex.path()).expect("read sample texture");
        let meta = inspect_texture(&raw).expect("inspect sample texture");
        assert!(meta.width() > 0 && meta.height() > 0);
    }
    if let Some(mat) = archive.entries().iter().find(|e| {
        e.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("mmaterial"))
    }) {
        let raw = archive.read_raw(mat.path()).expect("read sample material");
        let info = inspect_material(&raw).expect("inspect sample material");
        assert!(!info.properties().is_empty());
    }
}
