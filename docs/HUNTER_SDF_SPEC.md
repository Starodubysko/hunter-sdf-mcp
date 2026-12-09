# Snowdrop SDF Binary Specification

Format specification for Snowdrop `.sdftoc`/`.sdfdata` containers, compression,
encryption and asset payloads.

## 1. `.sdftoc` Container Format (`WEST`)

All integer fields in `.sdftoc` and `.sdfdata` TOC records are little-endian
unless noted otherwise.

### 1.1 Header and Version Dispatch

Offset `0x00..0x04` stores magic `0x54534557` (`"WEST"`), followed by
`u32 version` at `0x04`.

| `version` | Target Games | Header Size | DDS Table Entry | `game_id` | Cipher | Decompressor |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `22` (`0x16`) | The Division (`TD`) | `0x18` | `0x34` or `0x3C` | `0` | None | `zlib` |
| `23` (`0x17`) | The Division (`TD`) | `0x1C` | `0x34` (52 B) | `0` | None | `zlib` |
| `37` (`0x25`) | The Division 2 (`TD2`) | `0x30` | `0x3C` (60 B) | `1` | AES-192-OFB (`<= 0x100` B) | OodleLZ |
| `38` (`0x26`, `u16[0x28] != 0x13`) | `TD2` / `XDEF` | `0x30` | `0x3C` (60 B) | `2` | AES-192-OFB (`<= 0x100` B) | OodleLZ |
| `38` (`0x26`, `u16[0x28] == 0x13`) | `XDEF` variant | `0x30` | `0x3C` (60 B) | `3` | XTEA + DES-PCBC | OodleLZ |
| `41` (`0x29`) | Avatar: Frontiers of Pandora (`AFOP`) | `0x30` | `0x3C` (60 B) | `4` | XTEA + DES-PCBC | OodleLZ |
| `42` (`0x2a`) | Star Wars Outlaws (`SWOL`) | `0x30` | `0x3C` (60 B) | `5` | XTEA + DES-PCBC | OodleLZ |

### 1.2 Header Layout for `version > 0x24` (`v37`, `v38`, `v41`, `v42`)

1. **Fixed `0x30`-byte header (`0x00..0x30`).**
   - `0x00..0x04` (`u32`): magic `"WEST"` (`0x54534557`).
   - `0x04..0x08` (`u32`): `version`.
   - `0x08..0x0C` (`u32`): `toc_uncomp_size` (expected inflated TOC byte count).
   - `0x0C..0x10` (`u32`): `toc_comp_size` (byte count of encrypted and compressed TOC payload).
   - `0x10..0x14` (`u32`): `unk10` (reserved).
   - `0x14..0x18` (`u32`): `dds_cnt` (count of `0x3C`-byte metadata entries skipped before `dds_headers`).
   - `0x18..0x1C` (`u32`): `pkg_cnt` (count of `0x98`-byte embedded DDS/STF header records).
   - `0x1C..0x20` (`u32`): `unk1c` (count of 8-byte entries skipped after `flag1` and `flag2`).
   - `0x20..0x28` (8 bytes): reserved header bytes.
   - `0x28..0x2A` (`u16`): `variant_u16` (`0x13` switches `v38` from AES-192-OFB to XTEA + DES-PCBC).
   - `0x2A..0x30` (6 bytes): reserved header bytes.
2. **Tag block (`0x30..0x60`, 48 bytes).** Null-padded brand strings beginning `"massive\0"` and ending `"ubisoft\0"`. The same 48 bytes repeat as a footer after the compressed TOC payload.
3. **Flags and optional sections (starting at `pos = 0x60`).**
   - `pos + 0` (`u8`): `flag1`. When non-zero, skip `0x140` (320) bytes (signature block).
   - `pos + 1` (`u8`): `flag2`.
   - Skip `unk1c * 8` bytes.
   - When `flag2 != 0`, read `0x3C` (60) bytes containing null-padded 6-byte locale tags (`en-US`, `fr-FR`, `de-DE`, `es-ES`, `pt-BR`).
   - Skip `dds_cnt * 60` bytes (`4 * dds_cnt`, `48 * dds_cnt` and `8 * dds_cnt`).
4. **Embedded header table (`pkg_cnt * 0x98` bytes).** Each 152-byte record holds `{ u32 len; u8 data[148]; }`, prefixed with `"STF\x02"` or `"DDS "`.
5. **TOC payload (`toc_comp_size` bytes).** Decrypted per `game_id` (Section 2), then inflated with `zlib` to `toc_uncomp_size` bytes.
6. **Footer (`0x30` bytes).** Repeats the 48-byte tag block at EOF.

### 1.3 Header Layout for `version <= 0x24` (`v22`, `v23`)

Header size is `0x1C` for `v23` (`0x17`) or `0x18` for `v22` (`0x16`). `flag1`,
`flag2` and the `0x30`-byte tag block follow the header; `v23` uses `0x34`-byte
entries for `dds_cnt`. Whether each TOC chunk includes a `u16 pkg_id` is
controlled by `((tag_hi << 24) | (unk1c & 0xffffff)) > 2`.

## 2. Encryption and Compression

### 2.1 Cipher Dispatch and Key Parameters

Keys and IVs are proprietary per-title values supplied at runtime via a JSON
keyfile (`--keyfile`, `HUNTER_KEYFILE` or `hunter-keys.json`). See
[keys.example.json](../keys.example.json) for the JSON schema (`xtea` plus the
per-version fields listed below).

| `game_id` | Versions | Algorithm | Keyfile Field | Scope | Key Size | IV Size |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0` | `v22`, `v23` | None | - | Unencrypted | 0 bytes | 0 bytes |
| `1` | `v37` | AES-192-OFB | `aes_ofb_v37` | `min(len, 0x100)` bytes | 24 bytes | 16 bytes |
| `2` | `v38` | AES-192-OFB | `aes_ofb_v38` | `min(len, 0x100)` bytes | 24 bytes | 16 bytes |
| `3` | `v38 (0x13)` | XTEA + DES-PCBC | `xtea`, `des_pcbc_v38_alt` | `len & ~7` bytes | 16 + 8 bytes | 8 bytes |
| `4` | `v41` | XTEA + DES-PCBC | `xtea`, `des_pcbc_v41` | `len & ~7` bytes | 16 + 8 bytes | 8 bytes |
| `5` | `v42` | XTEA + DES-PCBC | `xtea`, `des_pcbc_v42` | `len & ~7` bytes | 16 + 8 bytes | 8 bytes |

### 2.2 XTEA + DES-PCBC

Applies to `game_id` `3`, `4` and `5` on buffers of length `N`:

1. Truncate active crypto length to `N_aligned = N & ~7`. Trailing `0..7` bytes remain unencrypted.
2. **Block 0 XTEA pass.** Interpret `buf[0..8]` as two little-endian `u32` values `(v0, v1)` and run 32 standard XTEA decrypt rounds with `delta = 0x9e3779b9`, initial `sum = 0xc6ef3720` and the 16-byte `xtea` key schedule as four little-endian `u32` words `K[0..4]`:

```text
for round in 0..32:
  v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + K[(sum >> 11) & 3]))) & 0xffffffff
  sum = (sum - 0x9e3779b9) & 0xffffffff
  v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + K[sum & 3]))) & 0xffffffff
```

Write `(v0, v1)` back to `buf[0..8]`.

3. **DES-PCBC pass.** Initialize `prev = u64_le(IV)`. For each 8-byte block `C_i = buf[off..off+8]` (`off = 0, 8, ..., N_aligned - 8`):
   - Decrypt `C_i` with single-key DES-ECB (`key8`) to get `D_i = u64_le(DES_Decrypt(C_i))`.
   - Compute `P_i = D_i ^ prev`.
   - Write `P_i` in little-endian order to `buf[off..off+8]`.
   - Advance the chain: `prev = u64_le(C_i) ^ P_i`.

### 2.3 AES-192-OFB

Applies to `game_id` `1` and `2`. Standard AES-192 in Output Feedback (OFB) mode
XORs only the first `min(len, 0x100)` bytes, leaving bytes at offset `>= 0x100`
untouched.

### 2.4 Decompression

- The TOC payload (`toc_comp_size`) always inflates with `zlib` after decryption.
- Asset chunk pages use `zlib` inflate when `game_id == 0`.
- Asset chunk pages for `game_id >= 1` use `OodleLZ_Decompress` (`oo2core_9_win64.dll`) with `fuzzSafe = 1`, `checkCRC = 0`, `verbosity = 0` and `threadPhase = 3`.

## 3. Decompressed TOC Tree and Chunk Descriptors

### 3.1 Binary Trie Node Layout

Traversal starts at offset `0` of the inflated TOC buffer with an empty path
prefix:

- `tag == 0x00`: invalid or unexpected EOF.
- `0x01 <= tag <= 0x1F`: path segment node. Reads `tag` bytes; bytes `< 0x80` are ASCII while bytes `>= 0x80` expand to two UTF-8 bytes `(b >> 6) | 0xc0`, `b & 0xbf`, then continues at `off + 1 + tag`.
- `0x41 <= tag <= 0x5A`: leaf file node. If `(tag & 0xF) == 1`, the entry has `0` chunks. Otherwise `num_chunks = max(1, (tag - 1) & 0xF)` (up to 15 chunks per file).
- Any other byte: internal binary split node. Reads `u32_le right_off`, recurses left at `off + 5` and then recurses right at `right_off`.

### 3.2 Leaf Chunk Records (`v41` and `v42`)

For `chunk_idx` in `0..num_chunks`:

1. If `chunk_idx == 0`: skip 4 reserved bytes. If `pkg_cnt > 0`, read `u8 hdr_flag`; if `hdr_flag & 3 != 0`, read `(hdr_flag & 3)`-byte little-endian `hdr_idx` selecting `dds_headers[hdr_idx]`.
2. Read `u8 cflags`.
3. `usize_len = (cflags & 3) + 1`; read `usize_len`-byte LE `uncomp_size`.
4. If `cflags & 0x20 != 0`: skip 1 byte, read `u8 csize_len` and read `csize_len`-byte LE `comp_size`. Else `comp_size = uncomp_size`.
5. `off_len = (cflags >> 2) & 7`; if `off_len == 0`, `offset = 8`, else read `off_len`-byte LE `offset`.
6. Read `u16_le pkg_id`.
7. If `(cflags & 0x20) != 0`, `(cflags & 0x40) == 0` and `uncomp_size >= 0x10001`: read `ceil(uncomp_size / 0x10000)` `u16_le` compressed page sizes. Else `pages = [comp_size]`.
8. Skip 4 bytes (`u32` hash).
9. `is_encrypted = (cflags >> 7) & 1`.

### 3.3 Leaf Chunk Records (`v22` through `v38`)

Differs from `v41` and `v42` in four places:

- Step 4 reads `comp_size` using `usize_len = (cflags & 3) + 1` with no skipped byte and no separate `csize_len` byte.
- Step 6 reads `u16_le pkg_id` only when `has_pkg_flag` is set; otherwise `pkg_id = 0`.
- Step 7 checks only `(cflags & 0x20) != 0` and `uncomp_size >= 0x10001` (ignoring bit `0x40`).
- Step 9 reads `is_encrypted = (cflags >> 6) & 1` instead of bit 7.

## 4. `.sdfdata` Naming and Chunk Extraction

### 4.1 Package Filename Resolution

- `layer = pkg_id // 1000` (integer division by `0x3e8`).
- `letter = chr(0x41 + layer)` (`'A'` for `0..999`, `'B'` for `1000..1999`, `'C'` for `2000..2999`).
- Standard name: `sdf-{letter}-{pkg_id:04d}.sdfdata`.
- When `letter == 'C'` and layer tags are loaded from `sdf.xml`, `sub = (pkg_id % 1000) // 100` selects `sdf-C-{pkg_id:04d}-{layer_tag}.sdfdata`.

### 4.2 Asset Extraction Order

1. If `hdr_idx` is set, start output with `dds_headers[hdr_idx]`.
2. For each chunk, open its `.sdfdata` package and seek to `chunk.offset`.
3. If `chunk.comp_size == chunk.uncomp_size`, read `uncomp_size` bytes verbatim without decryption or decompression.
4. Otherwise iterate `page_comp` in `chunk.pages`, tracking `rem = remaining_uncomp`:
   - `page_uncomp = rem` if `page_comp == chunk.comp_size`, else `min(rem, 0x10000)`.
   - If `page_comp == 0` or `page_comp == page_uncomp`, read `page_uncomp` raw bytes without decryption or decompression.
   - Otherwise read `page_comp` bytes, decrypt via `game_id` when `chunk.is_encrypted != 0` and decompress `page_comp -> page_uncomp` (`zlib` for `game_id == 0`, `OodleLZ_Decompress` for `game_id >= 1`).

## 5. Asset Binary Formats

### 5.1 Textures (`STF\x02` and `DDS `)

Reconstructed texture payloads (`hdr_bytes + chunk_bytes`) use one of three
containers:

1. **Snowdrop `STF\x02` header (`0x4C` = 76 bytes).**
   - `0x00..0x04`: magic `"STF\x02"` (`0x02544653` LE).
   - `0x04..0x0C` (`u64 q`): packed descriptor
     - `fmt = q & 0xFF` (format enum `0x03..0x4C`, mapped below).
     - `dim_type = (q >> 8) & 3` (`2` indicates a 3D volume texture).
     - `width = (q >> 10) & 0x7FFF`.
     - `height = (q >> 25) & 0x7FFF`.
     - `depth_or_array = (q >> 40) & 0x7FF` (`depth` if `dim_type == 2`, else `array_size`; minimum `1`).
     - `(q >> 51) & 0x1F`: reserved 5-bit field.
     - `base_mips = (q >> 56) & 0xF`.
     - `extra_sel = (q >> 60) & 3`; if `extra_sel != 0`, `extra_mips = (u32[8 + extra_sel * 4] >> 23) & 0xF`; `total_mips = base_mips + extra_mips`.
   - `0x0C..0x4C` (`u32[3..18]`): lower 22 bits encode packed mip and chunk size units.
   - **Mipmap layout and padding.** Pixel data starts at offset `0x4C` ordered smallest-to-largest. Before reading any mip whose byte size is `>= 0x1000`, if `(cursor & 0xF) != 0xC`, advance `cursor` to `cursor - ((cursor + 4) & 0xF) + 0x10`. Standard `DDS ` reverses mips to largest-to-smallest (`mip 0` first).

2. **`STF` enum to `DXGI_FORMAT` mapping.**
   - Block-compressed (`4x4`): `0x1C=72 (BC1_SRGB)`, `0x1D=71 (BC1)`, `0x1E=75 (BC2_SRGB)`, `0x1F=74 (BC2)`, `0x20=78 (BC3_SRGB)`, `0x21=77 (BC3)`, `0x45=80 (BC4_UNORM)`, `0x46=81 (BC4_SNORM)`, `0x47=83 (BC5_UNORM)`, `0x48=84 (BC5_SNORM)`, `0x49=95 (BC6H_UF16)`, `0x4A=96 (BC6H_SF16)`, `0x4B=98 (BC7_UNORM)`, `0x4C=99 (BC7_SRGB)`.
   - Uncompressed (`1x1`): `0x03=91 (BGRA8_SRGB)`, `0x04=87 (BGRA8)`, `0x05=2 (RGBA32F)`, `0x06=6 (RGB32F)`, `0x07=10 (RGBA16F)`, `0x08=16 (RG32F)`, `0x09=17 (RG32U)`, `0x0A=11 (RGBA16_UNORM)`, `0x0B=13 (RGBA16_SNORM)`, `0x0C=14 (RGBA16_SINT)`, `0x0D=29 (RGBA8_SRGB)`, `0x0E=28 (RGBA8_UNORM)`, `0x0F=30 (RGBA8_UINT)`, `0x10=34 (RG16F)`, `0x11=35 (RG16_UNORM)`, `0x12=36 (RG16_UINT)`, `0x13=37 (RG16_SNORM)`, `0x14=38 (RG16_SINT)`, `0x15=41 (R32F)`, `0x16=45 (D24S8)`, `0x17=49 (R8G8_UNORM)`, `0x19=56 (R16_UNORM)`, `0x1B=61 (R8_UNORM)`, `0x39=24 (R10G10B10A2_UNORM)`, `0x41=58 (R16_SNORM)`, `0x42=59 (R16_SINT)`, `0x43=63 (R8_SNORM)`, `0x44=64 (R8_SINT)`.

3. **Standard `DDS ` (`0x20534444`) and `0x20`-byte prefixed variant.** Payloads starting with `0x20534444` carry a 128-byte DDS header plus an optional 20-byte `DX10` extension (`0x30315844`, `dxgiFormat <= 0x76`) or legacy FourCC (`DXT1..DXT5`, `ATI1`, `ATI2`, `BC4*`, `BC5*`). `NVTT` (`0x5454564e`) triggers DXGI remapping. Prefixed payloads carry a `0x20`-byte header with shifted mip fields (`>> 1`) before DDS validation.

### 5.2 Models and Skeletons (`MMB`)

- **Header.**
  - `0x00..0x03`: magic `"MMB"`.
  - `0x03` (`u8`): `version` (must be `> 14`).
  - `0x04..0x08` (`u32`): base chunk byte size.
  - `0x08..0x0C` (`u32`): identifier hash.
  - `0x0C..0x10` (`u32`): `bone_count`.
- **Skeleton bones (`bone_count` records).**
  - `u16 name_len`, `u8[name_len] name`, `16 x f32` (`0x40`-byte 4x4 bind matrix decomposed to TRS quaternion) and `i16 parent_index` (`-1` for roots).
  - Post-load twist bone normalization transfers `x`, `y` or `z` axis rotations to matching `_twist` bones.
- **Mesh records (`u32 mesh_count`).**
  - `u16 name_len` + `name`.
  - `0x30` bytes of bounding floats (`12 x f32`), plus 2 bytes if `version == 10` or 1 byte otherwise.
  - `u16 attr_count_0` + `attr_count_0 * 4` bytes of `{ u16 format; u8 kind; u8 idx_and_stream; }` descriptors (`idx_and_stream & 0x80` selects the secondary stream buffer).
  - If `version >= 0x12`: `u16 attr_count_1` + `attr_count_1 * 4` bytes.
  - `u16 lod_count_a` + `lod_count_a * 66` bytes (`+2` extra if `version > 0x0d` and non-zero, `+3` if `version > 0x11`), byte and flag fields, `u8 submesh_count` + 4 bytes, `submesh_count` records (`0x24`, `0x18`, `0x1c` bytes), trailing counts and blobs, 8 skipped bytes, `u8 num_uv_scales` + `num_uv_scales * 4` bytes (`f32` UV scale table) and a `0x14`-byte stream descriptor (`version > 0x10` reads `u32 extra_count` of variable-length strings plus `u32`).
- **Geometry streams and vertex attributes.**
  - Index buffer: `u32` indices when `index_type == 1`, else `u16` indices.
  - Vertex attributes (`kind 0..10`):
    - `kind 0` (Position): `fmt == 0x0B` reads 4x `i16` `(x, y, z, scale)` scaled by `1 / 32767`; else reads 3x `f32`. Coordinates swizzle from Snowdrop `(X, Y, Z)` to `(+Z, -X, +Y)`.
    - `kind 2` (Bone Weights): `fmt == 0x13` (`u16x4`), `fmt == 0x0B` (`i16x4`) or `u8x4` (`/ 255`); `idx_and_stream & 1` selects weights `0..3` vs `4..7`.
    - `kind 3` (Bone Indices): `u16` (`fmt == 0x12` or `0x3C`) or `u8`, optionally remapped via the mesh bone palette.
    - `kind 4` (Normals): `fmt == 0x0E` (`u8x4` via `(v / 255) * 2 - 1`), `fmt == 0x06` (`f32x3`) or `i8x4` (`/ 127`), normalized and swizzled `(+Z, -X, +Y)` with optional tangent flip.
    - `kind 7` (UVs, `channel = idx & 0x7F`): `fmt == 0x08` reads `f32x2`; else reads `i16x2` divided by `32767` and multiplied by `uv_scale[channel]` (or `1`).
    - `kind 8` (Vertex Color): 4-byte `u32` RGBA.
    - `kind 1`, `5`, `6`, `9`, `10`: stride skip or no-op (`kind 1` skips 8 bytes if `fmt == 0x0B` else 12; `kind 5` skips 16 bytes if `fmt == 5` else `0`).

### 5.3 Binary Values and Materials (`\xffBV2` and `\xffBVM`)

- **Magic.** `0x325642ff` (`b"\xffBV2"`) or `0x4d5642ff` (`b"\xffBVM"`).
- **Varint encoding.**
  - `\xffBV2` encodes byte-width minus 1 in the low 2 bits (`b0 & 3`): `0 -> 1B (b0 >> 2)`, `1 -> 2B (u16 >> 2)`, `2 -> 4B (u32 >> 2)`, `3 -> 5B (u32_le at b1..b4)`.
  - `\xffBVM` encodes byte-width in the high 2 bits (`b0 >> 6`) analogously.
- **Structure.** Begins with a version varint (`4`), followed by string and value tables parsed recursively into typed slots (`0x00` string/symbol, `0x01`/`0x04` `f32`, `0x02` `2 x u32`, `0x03` `bool`, `0x07` `vec3`, `0x08` `i32`/`u32`, `0x09`/`0x0A` `vec2`, `0x0B`/`0x0C`/`0x0D` 4-component or matrix blocks, `0x0E..0x17` object and array nodes).
- **Materials.** `.mmaterial` payloads parse as `\xffBV2` or `\xffBVM`, resolving `"Parent"` for material inheritance and `"textures"` (array of structs with `"name"` and `"value"`) for texture bindings.
