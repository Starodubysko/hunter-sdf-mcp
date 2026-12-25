use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::write::ZlibEncoder;
use flate2::Compression;
use hunter_mcp::decompress::{KeyRing, SnowdropCipher};
use hunter_mcp::sdf::{
    discover_tocs, ArchiveOptions, AssetKind, ReaderError, SdfArchive, SdfError, SearchQuery,
};
use hunter_mcp::service::{
    EntrySelector, HunterService, InspectDetails, ServiceConfig, TextureExportFormat,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SyntheticChunkSpec<'a> {
    data: &'a [u8],
    compress: bool,
}

struct SyntheticEntrySpec<'a> {
    path: &'a str,
    header_index: Option<u8>,
    chunks: Vec<SyntheticChunkSpec<'a>>,
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn write_synthetic_archive(
    dir: &Path,
    embedded_headers: &[&[u8]],
    entries: &[SyntheticEntrySpec<'_>],
) -> PathBuf {
    fs::create_dir_all(dir).expect("create archive dir");

    let mut sdfdata = Vec::new();
    let mut trie = Vec::new();

    for (idx, entry) in entries.iter().enumerate() {
        let is_last = idx + 1 == entries.len();
        let branch_patch = if !is_last {
            trie.push(0x80);
            let patch_pos = trie.len();
            trie.extend_from_slice(&0u32.to_le_bytes());
            Some(patch_pos)
        } else {
            None
        };

        for seg in entry.path.as_bytes().chunks(0x1F) {
            trie.push(seg.len() as u8);
            trie.extend_from_slice(seg);
        }

        if entry.chunks.is_empty() {
            trie.push(0x41);
        } else {
            assert!(entry.chunks.len() <= 14);
            trie.push(0x41 + entry.chunks.len() as u8);

            for (c_idx, chunk) in entry.chunks.iter().enumerate() {
                if c_idx == 0 {
                    trie.extend_from_slice(&0u32.to_le_bytes());
                    if !embedded_headers.is_empty() {
                        match entry.header_index {
                            Some(h_idx) => {
                                trie.push(1);
                                trie.push(h_idx);
                            }
                            None => trie.push(0),
                        }
                    }
                }

                let offset = sdfdata.len() as u32;
                let uncomp_size = chunk.data.len() as u32;
                let (stored, comp_flag) = if chunk.compress {
                    (zlib_compress(chunk.data), 0x20u8)
                } else {
                    (chunk.data.to_vec(), 0u8)
                };
                let comp_size = stored.len() as u32;
                sdfdata.extend_from_slice(&stored);

                // 4-byte uncompressed length (bits 0..2 = 3) and 4-byte offset (bits 2..5 = 4).
                let cf = 0x03 | 0x10 | comp_flag;
                trie.push(cf);
                trie.extend_from_slice(&uncomp_size.to_le_bytes());
                if chunk.compress {
                    trie.extend_from_slice(&comp_size.to_le_bytes());
                }
                trie.extend_from_slice(&offset.to_le_bytes());
                trie.extend_from_slice(&0u32.to_le_bytes());
            }
        }

        if let Some(patch_pos) = branch_patch {
            let right_off = trie.len() as u32;
            trie[patch_pos..patch_pos + 4].copy_from_slice(&right_off.to_le_bytes());
        }
    }

    let comp_toc = zlib_compress(&trie);

    let mut toc = Vec::new();
    toc.extend_from_slice(b"WEST");
    toc.extend_from_slice(&23u32.to_le_bytes());
    toc.extend_from_slice(&(trie.len() as u32).to_le_bytes());
    toc.extend_from_slice(&(comp_toc.len() as u32).to_le_bytes());
    toc.extend_from_slice(&0u32.to_le_bytes()); // unk10
    toc.extend_from_slice(&0u32.to_le_bytes()); // dds_count
    toc.extend_from_slice(&(embedded_headers.len() as u32).to_le_bytes()); // pkg_count
    toc.extend_from_slice(&[0u8; 0x30]); // tag block
    toc.push(0); // flag1
    toc.push(1); // flag2 (locale block present)

    let mut locale_block = [0u8; 0x3C];
    locale_block[..5].copy_from_slice(b"en-US");
    toc.extend_from_slice(&locale_block);

    for hdr in embedded_headers {
        assert!(hdr.len() <= 0x94);
        let mut rec = [0u8; 0x98];
        rec[..4].copy_from_slice(&(hdr.len() as u32).to_le_bytes());
        rec[4..4 + hdr.len()].copy_from_slice(hdr);
        toc.extend_from_slice(&rec);
    }

    toc.extend_from_slice(&comp_toc);

    let toc_path = dir.join("sdf.sdftoc");
    fs::write(&toc_path, &toc).expect("write synthetic sdf.sdftoc");
    fs::write(dir.join("sdf-A-0000.sdfdata"), &sdfdata).expect("write synthetic sdfdata");
    toc_path
}

#[test]
fn discover_open_cache_search_and_extract_synthetic_archive() {
    let root = TempDirGuard::new("hunter_sdf_synth");
    let cache_dir = TempDirGuard::new("hunter_sdf_cache");

    let mod_a_dir = root.path().join("mod_a").join("sdf").join("pc").join("data");
    let mod_b_dir = root.path().join("mod_b").join("sdf").join("pc").join("data");

    let embedded_hdr = b"HDR_PREFIX_";
    let chunk_a = b"chunk_zero_payload_";
    let chunk_b = b"chunk_one_payload";
    let text_payload = b"name = test_script\nvalue = 42\n";

    let toc_a = write_synthetic_archive(
        &mod_a_dir,
        &[embedded_hdr],
        &[
            SyntheticEntrySpec {
                path: "assets/textures/hero_albedo.dds",
                header_index: Some(0),
                chunks: vec![
                    SyntheticChunkSpec {
                        data: chunk_a,
                        compress: true,
                    },
                    SyntheticChunkSpec {
                        data: chunk_b,
                        compress: false,
                    },
                ],
            },
            SyntheticEntrySpec {
                path: "assets/scripts/config.txt",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: text_payload,
                    compress: true,
                }],
            },
            SyntheticEntrySpec {
                path: "assets/models/prop_01.mmb",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: b"MMB\x10dummy",
                    compress: false,
                }],
            },
        ],
    );
    let _toc_b = write_synthetic_archive(
        &mod_b_dir,
        &[],
        &[SyntheticEntrySpec {
            path: "dlc/materials/rock.mmaterial",
            header_index: None,
            chunks: vec![SyntheticChunkSpec {
                data: b"\xffBV2payload",
                compress: false,
            }],
        }],
    );

    let discovered = discover_tocs(root.path()).expect("discover_tocs should succeed");
    assert_eq!(discovered.len(), 2);

    let opts = ArchiveOptions::new().with_cache_dir(cache_dir.path());
    let cold = SdfArchive::open_with_options(&toc_a, opts.clone()).expect("cold open");
    assert!(!cold.from_cache());
    assert_eq!(cold.version(), 23);
    assert_eq!(cold.game_id(), 0);
    assert_eq!(cold.entry_count(), 3);
    assert_eq!(cold.locales(), &["en-US"]);

    let warm = SdfArchive::open_with_options(&toc_a, opts).expect("warm cached open");
    assert!(warm.from_cache());
    assert_eq!(warm.entry_count(), 3);
    assert_eq!(warm.header(), cold.header());

    let tex_hits = warm
        .search(
            &SearchQuery::new()
                .with_glob("*/textures/*.dds")
                .with_kind(AssetKind::Texture)
                .with_extension("dds"),
        )
        .expect("glob + kind + ext search");
    assert_eq!(tex_hits.total_matches(), 1);
    assert_eq!(
        tex_hits.entries()[0].path(),
        "assets/textures/hero_albedo.dds"
    );

    let rx_hits = warm
        .search(&SearchQuery::new().with_regex(r"prop_\d+\.mmb$"))
        .expect("regex search");
    assert_eq!(rx_hits.total_matches(), 1);

    let page = warm
        .search(
            &SearchQuery::new()
                .with_substring("assets/")
                .with_offset(1)
                .with_limit(1),
        )
        .expect("paginated search");
    assert_eq!(page.total_matches(), 3);
    assert_eq!(page.entries().len(), 1);

    let tex_entry = warm
        .entry("assets/textures/hero_albedo.dds")
        .expect("texture entry present");
    assert_eq!(tex_entry.header_index(), Some(0));
    assert_eq!(tex_entry.chunks().len(), 2);

    let payload = warm
        .read_asset_payload(tex_entry.path())
        .expect("read multi-chunk payload");
    assert_eq!(payload.header(), Some(embedded_hdr.as_slice()));
    assert_eq!(payload.chunks().len(), 2);

    let mut expected = Vec::new();
    expected.extend_from_slice(embedded_hdr);
    expected.extend_from_slice(chunk_a);
    expected.extend_from_slice(chunk_b);
    assert_eq!(payload.into_bytes(), expected);

    let by_id = warm.read_raw(tex_entry.id()).expect("read by entry ID");
    assert_eq!(by_id, expected);

    let txt_bytes = warm
        .read_raw("assets/scripts/config.txt")
        .expect("read zlib-compressed text entry");
    assert_eq!(txt_bytes, text_payload);
}

#[test]
fn invalid_sdftoc_magic_returns_error() {
    let root = TempDirGuard::new("hunter_sdf_bad");
    let bad_toc = root.path().join("broken.sdftoc");
    fs::write(&bad_toc, b"NOT_WEST_HEADER_BYTES").expect("write bad toc");
    assert!(SdfArchive::open_with_options(&bad_toc, ArchiveOptions::new().with_disk_cache(false)).is_err());
}

#[test]
fn encrypted_v37_toc_requires_keyfile_and_opens_with_synthetic_keys() {
    let root = TempDirGuard::new("hunter_sdf_v37_keys");
    let data_dir = root.path().join("mod").join("sdf").join("pc").join("data");
    fs::create_dir_all(&data_dir).expect("create data dir");

    let payload = b"synthetic v37 encrypted toc test";
    let mut trie = Vec::new();
    let vpath = b"notes/readme.txt";
    trie.push(vpath.len() as u8);
    trie.extend_from_slice(vpath);
    trie.push(0x42); // 1 chunk
    trie.extend_from_slice(&0u32.to_le_bytes()); // chunk 0 prefix
    trie.push(0x03 | 0x10); // ul=4, ol=4, uncompressed
    trie.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    trie.extend_from_slice(&0u32.to_le_bytes()); // offset 0
    trie.extend_from_slice(&0u16.to_le_bytes()); // pkg_id 0 (present in v37+)
    trie.extend_from_slice(&0u32.to_le_bytes()); // trailing_hash

    let key = [0x11u8; 24];
    let iv = [0x22u8; 16];
    let mut comp_toc = zlib_compress(&trie);
    KeyRing::empty()
        .with_aes_ofb_v37(key, iv)
        .decrypt(SnowdropCipher::Aes192OfbV37, &mut comp_toc)
        .expect("encrypt synthetic v37 TOC via OFB");

    // Version 37 uses the 0x30-byte fixed header.
    let mut toc = Vec::new();
    toc.extend_from_slice(b"WEST");
    toc.extend_from_slice(&37u32.to_le_bytes());
    toc.extend_from_slice(&(trie.len() as u32).to_le_bytes());
    toc.extend_from_slice(&(comp_toc.len() as u32).to_le_bytes());
    toc.extend_from_slice(&[0u8; 0x20]); // unk10..0x30
    toc.extend_from_slice(&[0u8; 0x30]); // tag block
    toc.push(0); // flag1
    toc.push(0); // flag2
    toc.extend_from_slice(&comp_toc);

    let toc_path = data_dir.join("sdf.sdftoc");
    fs::write(&toc_path, &toc).expect("write v37 sdf.sdftoc");
    fs::write(data_dir.join("sdf-A-0000.sdfdata"), payload).expect("write sdfdata");

    // Empty keyfile must fail with MissingKey naming aes_ofb_v37 and keys.example.json.
    let empty_keyfile = root.path().join("empty-keys.json");
    fs::write(&empty_keyfile, "{}").expect("write empty keyfile");
    let err = match SdfArchive::open_with_options(
        &toc_path,
        ArchiveOptions::new()
            .with_disk_cache(false)
            .with_keyfile(&empty_keyfile),
    ) {
        Ok(_) => panic!("missing aes_ofb_v37 key must fail"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(msg.contains("aes_ofb_v37"), "expected key name in error: {msg}");
    assert!(
        msg.contains("keys.example.json"),
        "expected keys.example.json hint in error: {msg}"
    );

    // Valid synthetic keyfile opens through both SdfArchive and HunterService.
    let valid_keyfile = root.path().join("synth-keys.json");
    fs::write(
        &valid_keyfile,
        format!(
            r#"{{"aes_ofb_v37":{{"key":"{}","iv":"{}"}}}}"#,
            "11".repeat(24),
            "22".repeat(16)
        ),
    )
    .expect("write synthetic keyfile");

    let archive = SdfArchive::open_with_options(
        &toc_path,
        ArchiveOptions::new()
            .with_disk_cache(false)
            .with_keyfile(&valid_keyfile),
    )
    .expect("open v37 TOC with synthetic keyfile");
    assert_eq!(archive.version(), 37);
    assert_eq!(archive.read_raw("notes/readme.txt").expect("read payload"), payload);

    let service = HunterService::with_config(
        ServiceConfig::from_env()
            .with_disk_cache(false)
            .with_keyfile_path(&valid_keyfile),
    );
    let stats = service.toc_stats(&toc_path).expect("service toc_stats with keyfile");
    assert_eq!(stats.version(), 37);
    assert_eq!(stats.entry_count(), 1);
}

#[test]
#[ignore = "requires HUNTER_TEST_GAME_DIR or HUNTER_DEFAULT_GAME_DIR pointing to local Snowdrop archives"]
fn live_game_discover_and_cache_roundtrip() {
    let game_dir = std::env::var("HUNTER_TEST_GAME_DIR")
        .or_else(|_| std::env::var("HUNTER_DEFAULT_GAME_DIR"))
        .expect("set HUNTER_TEST_GAME_DIR or HUNTER_DEFAULT_GAME_DIR to run live-game tests");
    let tocs = discover_tocs(&game_dir).expect("discover_tocs on live game dir");
    assert!(!tocs.is_empty(), "no .sdftoc archives found under {game_dir}");

    let cache_dir = TempDirGuard::new("hunter_live_cache");
    let opts = ArchiveOptions::new().with_cache_dir(cache_dir.path());
    let cold = SdfArchive::open_with_options(&tocs[0], opts.clone()).expect("cold open");
    assert!(!cold.from_cache());
    assert!(cold.entry_count() > 0);

    let warm = SdfArchive::open_with_options(&tocs[0], opts).expect("warm open");
    assert!(warm.from_cache());
    assert_eq!(warm.entry_count(), cold.entry_count());
}

fn write_paged_zlib_archive(
    dir: &Path,
    path: &str,
    page0: &[u8],
    page1: &[u8],
    declared_comp_override: Option<u32>,
) -> PathBuf {
    fs::create_dir_all(dir).expect("create paged dir");
    let c0 = zlib_compress(page0);
    let c1 = zlib_compress(page1);
    let mut sdfdata = Vec::new();
    sdfdata.extend_from_slice(&c0);
    sdfdata.extend_from_slice(&c1);
    // Append trailing bytes so EOF checks alone would not catch an oversized page table.
    sdfdata.extend_from_slice(&[0xEE; 128]);

    let uncomp_size = (page0.len() + page1.len()) as u32;
    let actual_comp = (c0.len() + c1.len()) as u32;
    let comp_size = declared_comp_override.unwrap_or(actual_comp);

    let mut trie = Vec::new();
    for seg in path.as_bytes().chunks(0x1F) {
        trie.push(seg.len() as u8);
        trie.extend_from_slice(seg);
    }
    trie.push(0x42); // 1 chunk
    trie.extend_from_slice(&0u32.to_le_bytes()); // chunk 0 prefix
    trie.push(0x03 | 0x10 | 0x20); // ul=4, ol=4, compressed
    trie.extend_from_slice(&uncomp_size.to_le_bytes());
    trie.extend_from_slice(&comp_size.to_le_bytes());
    trie.extend_from_slice(&0u32.to_le_bytes()); // offset 0
    trie.extend_from_slice(&(c0.len() as u16).to_le_bytes());
    trie.extend_from_slice(&(c1.len() as u16).to_le_bytes());
    trie.extend_from_slice(&0u32.to_le_bytes()); // trailing_hash

    let comp_toc = zlib_compress(&trie);
    let mut toc = Vec::new();
    toc.extend_from_slice(b"WEST");
    toc.extend_from_slice(&23u32.to_le_bytes());
    toc.extend_from_slice(&(trie.len() as u32).to_le_bytes());
    toc.extend_from_slice(&(comp_toc.len() as u32).to_le_bytes());
    toc.extend_from_slice(&0u32.to_le_bytes());
    toc.extend_from_slice(&0u32.to_le_bytes());
    toc.extend_from_slice(&0u32.to_le_bytes());
    toc.extend_from_slice(&[0u8; 0x30]);
    toc.push(0);
    toc.push(0);
    toc.extend_from_slice(&comp_toc);

    let toc_path = dir.join("sdf.sdftoc");
    fs::write(&toc_path, &toc).expect("write paged sdftoc");
    fs::write(dir.join("sdf-A-0000.sdfdata"), &sdfdata).expect("write paged sdfdata");
    toc_path
}

#[test]
fn paged_chunk_extracts_when_valid_and_rejects_mismatched_compressed_size() {
    let root = TempDirGuard::new("hunter_sdf_paged");
    let page0 = vec![0x11u8; 0x10000];
    let page1 = vec![0x22u8; 0x200];

    let good_toc = write_paged_zlib_archive(&root.path().join("good"), "big/data.bin", &page0, &page1, None);
    let good = SdfArchive::open_with_options(&good_toc, ArchiveOptions::new().with_disk_cache(false))
        .expect("open valid paged archive");
    let got = good.read_raw("big/data.bin").expect("read valid paged chunk");
    assert_eq!(got.len(), page0.len() + page1.len());
    assert_eq!(&got[..page0.len()], page0.as_slice());
    assert_eq!(&got[page0.len()..], page1.as_slice());

    let short_toc = write_paged_zlib_archive(
        &root.path().join("short"),
        "big/data.bin",
        &page0,
        &page1,
        Some(10),
    );
    let short_arch = SdfArchive::open_with_options(&short_toc, ArchiveOptions::new().with_disk_cache(false))
        .expect("open short paged archive");
    assert!(matches!(
        short_arch.read_raw("big/data.bin"),
        Err(SdfError::Reader(ReaderError::InvalidChunkLayout { .. }))
    ));

    let over_toc = write_paged_zlib_archive(
        &root.path().join("over"),
        "big/data.bin",
        &page0,
        &page1,
        Some(10_000),
    );
    let over_arch = SdfArchive::open_with_options(&over_toc, ArchiveOptions::new().with_disk_cache(false))
        .expect("open over paged archive");
    assert!(matches!(
        over_arch.read_raw("big/data.bin"),
        Err(SdfError::Reader(ReaderError::InvalidChunkLayout { .. }))
    ));
}

fn build_stf2_rgba8(width: u32, height: u32, fmt_byte: u8) -> Vec<u8> {
    let mut out = vec![0u8; 0x4C];
    out[..4].copy_from_slice(b"STF\x02");
    let q: u64 = (fmt_byte as u64)
        | (1u64 << 8)
        | ((width as u64 & 0x7FFF) << 10)
        | ((height as u64 & 0x7FFF) << 25)
        | (1u64 << 40)
        | (1u64 << 56);
    out[4..12].copy_from_slice(&q.to_le_bytes());
    let pixel_bytes = if fmt_byte == 0x49 {
        // BC6H_UF16: 16 bytes per 4x4 block.
        width.div_ceil(4) as usize * height.div_ceil(4) as usize * 16
    } else {
        (width * height * 4) as usize
    };
    out.resize(out.len() + pixel_bytes, 0x33);
    out
}

#[test]
fn memory_budget_rejects_full_read_while_prefix_inspect_succeeds() {
    let root = TempDirGuard::new("hunter_sdf_budget");
    let big_tex = build_stf2_rgba8(32, 32, 0x0E); // 4096 + 76 = 4172 bytes
    let toc = write_synthetic_archive(
        &root.path().join("data"),
        &[],
        &[SyntheticEntrySpec {
            path: "art/large.dds",
            header_index: None,
            chunks: vec![SyntheticChunkSpec {
                data: &big_tex,
                compress: false,
            }],
        }],
    );

    let archive = SdfArchive::open_with_options(
        &toc,
        ArchiveOptions::new()
            .with_disk_cache(false)
            .with_max_entry_bytes(512),
    )
    .expect("open archive with small budget");
    assert!(matches!(
        archive.read_raw("art/large.dds"),
        Err(SdfError::Reader(ReaderError::MemoryBudgetExceeded { .. }))
    ));

    let service = HunterService::with_config(
        ServiceConfig::from_env()
            .with_disk_cache(false)
            .with_max_entry_bytes(512),
    );
    let report = service
        .inspect(&toc, &EntrySelector::Path("art/large.dds".to_string()))
        .expect("inspect texture header without full extraction");
    assert_eq!(report.assembled_size(), big_tex.len());
    assert!(matches!(report.details(), InspectDetails::Texture(m) if m.width() == 32 && m.height() == 32));
}

#[test]
fn service_archive_cache_invalidates_evicts_lru_and_respects_zero_capacity() {
    let root = TempDirGuard::new("hunter_sdf_memcache");
    let toc_a = write_synthetic_archive(
        &root.path().join("a"),
        &[],
        &[SyntheticEntrySpec {
            path: "a.txt",
            header_index: None,
            chunks: vec![SyntheticChunkSpec {
                data: b"v1",
                compress: false,
            }],
        }],
    );
    let toc_b = write_synthetic_archive(
        &root.path().join("b"),
        &[],
        &[SyntheticEntrySpec {
            path: "b.txt",
            header_index: None,
            chunks: vec![SyntheticChunkSpec {
                data: b"b1",
                compress: false,
            }],
        }],
    );
    let toc_c = write_synthetic_archive(
        &root.path().join("c"),
        &[],
        &[SyntheticEntrySpec {
            path: "c.txt",
            header_index: None,
            chunks: vec![SyntheticChunkSpec {
                data: b"c1",
                compress: false,
            }],
        }],
    );

    let service = HunterService::with_config(
        ServiceConfig::from_env()
            .with_disk_cache(false)
            .with_memory_cache_capacity(2),
    );
    assert_eq!(service.toc_stats(&toc_a).unwrap().entry_count(), 1);
    assert_eq!(service.toc_stats(&toc_b).unwrap().entry_count(), 1);
    assert_eq!(service.cached_archive_count(), 2);
    assert_eq!(service.toc_stats(&toc_c).unwrap().entry_count(), 1);
    assert_eq!(service.cached_archive_count(), 2);

    // Replace toc_a with different size (2 entries) during the same service session.
    write_synthetic_archive(
        &root.path().join("a"),
        &[],
        &[
            SyntheticEntrySpec {
                path: "a1.txt",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: b"updated-payload-1",
                    compress: false,
                }],
            },
            SyntheticEntrySpec {
                path: "a2.txt",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: b"updated-payload-2",
                    compress: false,
                }],
            },
        ],
    );
    assert_eq!(service.toc_stats(&toc_a).unwrap().entry_count(), 2);

    let no_mem = HunterService::with_config(
        ServiceConfig::from_env()
            .with_disk_cache(false)
            .with_memory_cache_capacity(0),
    );
    assert_eq!(no_mem.toc_stats(&toc_a).unwrap().entry_count(), 2);
    assert_eq!(no_mem.cached_archive_count(), 0);
}

#[test]
fn export_texture_stages_writes_and_disambiguates_same_stem_flat_exports() {
    let root = TempDirGuard::new("hunter_sdf_export_safe");
    let out_dir = root.path().join("out");
    let bc6h = build_stf2_rgba8(4, 4, 0x49); // BC6H_UF16: PNG preview unsupported
    let tex_a = build_stf2_rgba8(4, 4, 0x0E);
    let mut tex_b = build_stf2_rgba8(4, 4, 0x0E);
    tex_b[0x4C] = 0x99;

    let toc = write_synthetic_archive(
        &root.path().join("data"),
        &[],
        &[
            SyntheticEntrySpec {
                path: "fx/hdr.dds",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: &bc6h,
                    compress: false,
                }],
            },
            SyntheticEntrySpec {
                path: "dir_a/diffuse.dds",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: &tex_a,
                    compress: false,
                }],
            },
            SyntheticEntrySpec {
                path: "dir_b/diffuse.dds",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: &tex_b,
                    compress: false,
                }],
            },
        ],
    );

    let service = HunterService::with_config(ServiceConfig::from_env().with_disk_cache(false));

    // BC6H with Both fails before writing DDS or PNG.
    assert!(service
        .export_texture(
            &toc,
            &EntrySelector::Path("fx/hdr.dds".to_string()),
            &out_dir,
            TextureExportFormat::Both,
            false,
        )
        .is_err());
    assert!(
        !out_dir.exists() || fs::read_dir(&out_dir).unwrap().next().is_none(),
        "failed BC6H export must leave no partial files"
    );

    let r1 = service
        .export_texture(
            &toc,
            &EntrySelector::Path("dir_a/diffuse.dds".to_string()),
            &out_dir,
            TextureExportFormat::Dds,
            false,
        )
        .expect("export dir_a/diffuse.dds");
    let r2 = service
        .export_texture(
            &toc,
            &EntrySelector::Path("dir_b/diffuse.dds".to_string()),
            &out_dir,
            TextureExportFormat::Dds,
            false,
        )
        .expect("export dir_b/diffuse.dds");
    let p1 = PathBuf::from(r1.files_written()[0].path());
    let p2 = PathBuf::from(r2.files_written()[0].path());
    assert_ne!(p1, p2);
    assert!(p1.is_file() && p2.is_file());
    assert_ne!(fs::read(&p1).unwrap(), fs::read(&p2).unwrap());
}

#[test]
fn disk_cache_rejects_corrupted_hash_table() {
    let root = TempDirGuard::new("hunter_sdf_cache_corrupt");
    let cache_dir = TempDirGuard::new("hunter_sdf_cache_corrupt_dir");
    let toc = write_synthetic_archive(
        &root.path().join("data"),
        &[],
        &[
            SyntheticEntrySpec {
                path: "assets/alpha.txt",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: b"alpha",
                    compress: false,
                }],
            },
            SyntheticEntrySpec {
                path: "assets/beta.txt",
                header_index: None,
                chunks: vec![SyntheticChunkSpec {
                    data: b"beta",
                    compress: false,
                }],
            },
        ],
    );

    let opts = ArchiveOptions::new().with_cache_dir(cache_dir.path());
    let cold = SdfArchive::open_with_options(&toc, opts.clone()).expect("cold open");
    assert!(!cold.from_cache());

    let hmci_path = fs::read_dir(cache_dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "hmci"))
        .expect("hmci file written");
    let original = fs::read(&hmci_path).unwrap();

    // Case 1: flip a byte inside the trailing by_hash table so hash no longer matches entry path.
    let mut bad_hash = original.clone();
    let tail_len = bad_hash.len();
    bad_hash[tail_len - 12] ^= 0xFF;
    fs::write(&hmci_path, &bad_hash).unwrap();
    let reloaded1 = SdfArchive::open_with_options(&toc, opts.clone()).expect("reparse on bad hash");
    assert!(!reloaded1.from_cache());
    assert!(reloaded1.entry("assets/alpha.txt").is_some());
    assert!(reloaded1.entry("assets/beta.txt").is_some());

    // Case 2: swap the two (u64 hash, u32 id) entries so by_hash is unsorted.
    let mut unsorted = original.clone();
    let n = unsorted.len();
    let a = unsorted[n - 24..n - 12].to_vec();
    let b = unsorted[n - 12..n].to_vec();
    unsorted[n - 24..n - 12].copy_from_slice(&b);
    unsorted[n - 12..n].copy_from_slice(&a);
    fs::write(&hmci_path, &unsorted).unwrap();
    let reloaded2 = SdfArchive::open_with_options(&toc, opts.clone()).expect("reparse on unsorted");
    assert!(!reloaded2.from_cache());

    // Case 3: truncate hash_cnt to 1 (mismatched with 2 entries).
    let mut mismatched = original[..original.len() - 12].to_vec();
    let cnt_off = original.len() - 28;
    mismatched[cnt_off..cnt_off + 4].copy_from_slice(&1u32.to_le_bytes());
    fs::write(&hmci_path, &mismatched).unwrap();
    let reloaded3 = SdfArchive::open_with_options(&toc, opts).expect("reparse on mismatched count");
    assert!(!reloaded3.from_cache());
}
