use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::ZlibEncoder;
use flate2::Compression;
use hunter_mcp::decompress::{KeyRing, SnowdropCipher};
use hunter_mcp::sdf::{discover_tocs, ArchiveOptions, AssetKind, SdfArchive, SearchQuery};
use hunter_mcp::service::{HunterService, ServiceConfig};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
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
