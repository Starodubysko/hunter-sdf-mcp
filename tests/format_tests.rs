use std::io::Cursor;

use hunter_mcp::formats::{
    convert_to_dds, decode_rgba8, detect_format, export_png_preview, inspect_material,
    inspect_texture, BinaryValueFormat, BinaryValueNode, DetectedAssetFormat, TextureContainerKind,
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
    let mut ints: Vec<i32> = Vec::new();
    ints.push(0); // arr_len
    ints.push(4); // map_len
    // Keys
    ints.push((0 << 3) | 2); // shaderFile
    ints.push((2 << 3) | 2); // Parent
    ints.push((4 << 3) | 2); // AlphaTest
    ints.push((5 << 3) | 2); // Type
    // Values
    ints.push((1 << 3) | 2); // shader path
    ints.push((3 << 3) | 2); // parent path
    ints.push((2 << 2) | 3); // Bool(true)
    ints.push((2 << 2) | 0); // Int(2)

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
