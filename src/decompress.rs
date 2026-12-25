//! Compression codecs, Snowdrop TOC/chunk ciphers, runtime key ring and dynamic Oodle loader.

use std::ffi::c_void;
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes192;
use des::Des;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use serde::Deserialize;
use thiserror::Error;

const OODLE_DLL_NAME: &str = "oo2core_9_win64.dll";
const OODLE_FUZZ_SAFE_YES: i32 = 1;
const OODLE_CHECK_CRC_NO: i32 = 0;
const OODLE_VERBOSITY_NONE: i32 = 0;
const OODLE_DECODE_UNTHREADED: i32 = 3;

const XTEA_DELTA: u32 = 0x9E37_79B9;
const XTEA_ROUNDS: u32 = 32;
const AES_OFB_HEAD_LIMIT: usize = 0x100;

/// Default filename checked beside the executable and in the working directory.
pub const KEYFILE_NAME: &str = "hunter-keys.json";

/// Environment variable specifying an explicit keyfile path.
pub const KEYFILE_ENV_VAR: &str = "HUNTER_KEYFILE";

/// AES-192-OFB key and initialization vector pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aes192KeyIv {
    key: [u8; 24],
    iv: [u8; 16],
}

impl Aes192KeyIv {
    /// Creates an AES-192-OFB key/IV pair from raw bytes.
    pub const fn new(key: [u8; 24], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }

    pub const fn key(&self) -> &[u8; 24] {
        &self.key
    }

    pub const fn iv(&self) -> &[u8; 16] {
        &self.iv
    }
}

/// DES-PCBC key and initialization vector pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesKeyIv {
    key: [u8; 8],
    iv: [u8; 8],
}

impl DesKeyIv {
    /// Creates a DES-PCBC key/IV pair from raw bytes.
    pub const fn new(key: [u8; 8], iv: [u8; 8]) -> Self {
        Self { key, iv }
    }

    pub const fn key(&self) -> &[u8; 8] {
        &self.key
    }

    pub const fn iv(&self) -> &[u8; 8] {
        &self.iv
    }
}

#[derive(Debug, Deserialize)]
struct RawKeyIv {
    key: String,
    iv: String,
}

#[derive(Debug, Deserialize)]
struct RawKeyRing {
    xtea: Option<String>,
    aes_ofb_v37: Option<RawKeyIv>,
    aes_ofb_v38: Option<RawKeyIv>,
    des_pcbc_v38_alt: Option<RawKeyIv>,
    des_pcbc_v41: Option<RawKeyIv>,
    des_pcbc_v42: Option<RawKeyIv>,
}

/// Runtime Snowdrop cipher key material loaded from JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawKeyRing")]
pub struct KeyRing {
    xtea: Option<[u32; 4]>,
    aes_ofb_v37: Option<Aes192KeyIv>,
    aes_ofb_v38: Option<Aes192KeyIv>,
    des_pcbc_v38_alt: Option<DesKeyIv>,
    des_pcbc_v41: Option<DesKeyIv>,
    des_pcbc_v42: Option<DesKeyIv>,
    source_path: Option<PathBuf>,
}

impl TryFrom<RawKeyRing> for KeyRing {
    type Error = String;

    fn try_from(raw: RawKeyRing) -> Result<Self, Self::Error> {
        let xtea = match raw.xtea {
            Some(hex) => {
                let bytes = decode_hex_exact::<16>(&hex, "xtea")?;
                Some([
                    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                    u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
                    u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
                    u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
                ])
            }
            None => None,
        };
        let aes_ofb_v37 = raw
            .aes_ofb_v37
            .map(|pair| parse_aes192_pair(&pair, "aes_ofb_v37"))
            .transpose()?;
        let aes_ofb_v38 = raw
            .aes_ofb_v38
            .map(|pair| parse_aes192_pair(&pair, "aes_ofb_v38"))
            .transpose()?;
        let des_pcbc_v38_alt = raw
            .des_pcbc_v38_alt
            .map(|pair| parse_des_pair(&pair, "des_pcbc_v38_alt"))
            .transpose()?;
        let des_pcbc_v41 = raw
            .des_pcbc_v41
            .map(|pair| parse_des_pair(&pair, "des_pcbc_v41"))
            .transpose()?;
        let des_pcbc_v42 = raw
            .des_pcbc_v42
            .map(|pair| parse_des_pair(&pair, "des_pcbc_v42"))
            .transpose()?;

        Ok(Self {
            xtea,
            aes_ofb_v37,
            aes_ofb_v38,
            des_pcbc_v38_alt,
            des_pcbc_v41,
            des_pcbc_v42,
            source_path: None,
        })
    }
}

impl KeyRing {
    /// Creates an empty key ring with no cipher keys configured.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parses a `KeyRing` from a JSON string, validating hex key and IV lengths.
    pub fn from_json_str(json: &str) -> Result<Self, DecompressError> {
        serde_json::from_str(json).map_err(|err| DecompressError::InvalidKeyFile {
            path: PathBuf::from("<inline>"),
            reason: err.to_string(),
        })
    }

    /// Reads and validates a `KeyRing` from a JSON file path.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, DecompressError> {
        let path_ref = path.as_ref();
        let text = fs::read_to_string(path_ref).map_err(|source| DecompressError::KeyFileIo {
            path: path_ref.to_path_buf(),
            source,
        })?;
        let mut ring: Self =
            serde_json::from_str(&text).map_err(|err| DecompressError::InvalidKeyFile {
                path: path_ref.to_path_buf(),
                reason: err.to_string(),
            })?;
        ring.source_path = Some(path_ref.to_path_buf());
        Ok(ring)
    }

    /// Loads a key ring from an explicit path, `HUNTER_KEYFILE`, executable directory
    /// `hunter-keys.json` or working directory `hunter-keys.json`.
    /// Returns an empty key ring when no explicit path or env var is set and no default file exists.
    pub fn load(explicit_path: Option<&Path>) -> Result<Self, DecompressError> {
        if let Some(path) = explicit_path {
            return Self::from_file(path);
        }
        if let Ok(env_path) = std::env::var(KEYFILE_ENV_VAR) {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                return Self::from_file(trimmed);
            }
        }
        for candidate in default_keyfile_candidates() {
            if candidate.is_file() {
                return Self::from_file(&candidate);
            }
        }
        Ok(Self::empty())
    }

    /// Loads a key ring using default discovery (`HUNTER_KEYFILE`, executable dir, cwd).
    pub fn load_default() -> Result<Self, DecompressError> {
        Self::load(None)
    }

    pub fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    pub fn with_xtea(mut self, key: [u32; 4]) -> Self {
        self.xtea = Some(key);
        self
    }

    pub fn with_aes_ofb_v37(mut self, key: [u8; 24], iv: [u8; 16]) -> Self {
        self.aes_ofb_v37 = Some(Aes192KeyIv::new(key, iv));
        self
    }

    pub fn with_aes_ofb_v38(mut self, key: [u8; 24], iv: [u8; 16]) -> Self {
        self.aes_ofb_v38 = Some(Aes192KeyIv::new(key, iv));
        self
    }

    pub fn with_des_pcbc_v38_alt(mut self, key: [u8; 8], iv: [u8; 8]) -> Self {
        self.des_pcbc_v38_alt = Some(DesKeyIv::new(key, iv));
        self
    }

    pub fn with_des_pcbc_v41(mut self, key: [u8; 8], iv: [u8; 8]) -> Self {
        self.des_pcbc_v41 = Some(DesKeyIv::new(key, iv));
        self
    }

    pub fn with_des_pcbc_v42(mut self, key: [u8; 8], iv: [u8; 8]) -> Self {
        self.des_pcbc_v42 = Some(DesKeyIv::new(key, iv));
        self
    }

    pub fn xtea(&self) -> Option<[u32; 4]> {
        self.xtea
    }

    pub fn aes_ofb_v37(&self) -> Option<Aes192KeyIv> {
        self.aes_ofb_v37
    }

    pub fn aes_ofb_v38(&self) -> Option<Aes192KeyIv> {
        self.aes_ofb_v38
    }

    pub fn des_pcbc_v38_alt(&self) -> Option<DesKeyIv> {
        self.des_pcbc_v38_alt
    }

    pub fn des_pcbc_v41(&self) -> Option<DesKeyIv> {
        self.des_pcbc_v41
    }

    pub fn des_pcbc_v42(&self) -> Option<DesKeyIv> {
        self.des_pcbc_v42
    }

    /// Decrypts a Snowdrop TOC or chunk page buffer in place for `cipher`.
    pub fn decrypt(&self, cipher: SnowdropCipher, buf: &mut [u8]) -> Result<(), DecompressError> {
        let missing = |key_name: &'static str| DecompressError::MissingKey {
            key_name,
            searched: self.searched_paths(),
        };
        match cipher {
            SnowdropCipher::None => Ok(()),
            SnowdropCipher::Aes192OfbV37 => {
                let pair = self.aes_ofb_v37.ok_or_else(|| missing("aes_ofb_v37"))?;
                decrypt_aes_192_ofb_head(buf, pair.key(), pair.iv());
                Ok(())
            }
            SnowdropCipher::Aes192OfbV38 => {
                let pair = self.aes_ofb_v38.ok_or_else(|| missing("aes_ofb_v38"))?;
                decrypt_aes_192_ofb_head(buf, pair.key(), pair.iv());
                Ok(())
            }
            SnowdropCipher::XteaDesPcbcV38Alt => {
                let xtea = self.xtea.ok_or_else(|| missing("xtea"))?;
                let pair = self
                    .des_pcbc_v38_alt
                    .ok_or_else(|| missing("des_pcbc_v38_alt"))?;
                decrypt_xtea_des_pcbc(buf, &xtea, pair.key(), pair.iv());
                Ok(())
            }
            SnowdropCipher::XteaDesPcbcV41 => {
                let xtea = self.xtea.ok_or_else(|| missing("xtea"))?;
                let pair = self.des_pcbc_v41.ok_or_else(|| missing("des_pcbc_v41"))?;
                decrypt_xtea_des_pcbc(buf, &xtea, pair.key(), pair.iv());
                Ok(())
            }
            SnowdropCipher::XteaDesPcbcV42 => {
                let xtea = self.xtea.ok_or_else(|| missing("xtea"))?;
                let pair = self.des_pcbc_v42.ok_or_else(|| missing("des_pcbc_v42"))?;
                decrypt_xtea_des_pcbc(buf, &xtea, pair.key(), pair.iv());
                Ok(())
            }
        }
    }

    fn searched_paths(&self) -> Vec<PathBuf> {
        match &self.source_path {
            Some(path) => vec![path.clone()],
            None => default_keyfile_candidates(),
        }
    }
}

/// Returns candidate keyfile paths in discovery order (`HUNTER_KEYFILE`, exe dir, cwd).
pub fn default_keyfile_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(env_path) = std::env::var(KEYFILE_ENV_VAR) {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            candidates.push(dir.join(KEYFILE_NAME));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(KEYFILE_NAME));
    }
    candidates
}

fn parse_aes192_pair(raw: &RawKeyIv, field: &'static str) -> Result<Aes192KeyIv, String> {
    let key = decode_hex_exact::<24>(&raw.key, &format!("{field}.key"))?;
    let iv = decode_hex_exact::<16>(&raw.iv, &format!("{field}.iv"))?;
    Ok(Aes192KeyIv::new(key, iv))
}

fn parse_des_pair(raw: &RawKeyIv, field: &'static str) -> Result<DesKeyIv, String> {
    let key = decode_hex_exact::<8>(&raw.key, &format!("{field}.key"))?;
    let iv = decode_hex_exact::<8>(&raw.iv, &format!("{field}.iv"))?;
    Ok(DesKeyIv::new(key, iv))
}

fn decode_hex_exact<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let expected_chars = N * 2;
    if hex.len() != expected_chars {
        return Err(format!(
            "field '{field}' must be {N} bytes ({expected_chars} hex chars), got {} chars",
            hex.len()
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])
            .ok_or_else(|| format!("field '{field}' contains invalid hex character"))?;
        let lo = hex_nibble(bytes[idx * 2 + 1])
            .ok_or_else(|| format!("field '{field}' contains invalid hex character"))?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

type OodleDecompressFn = unsafe extern "C" fn(
    comp_buf: *const u8,
    comp_buf_size: usize,
    raw_buf: *mut u8,
    raw_len: usize,
    fuzz_safe: i32,
    check_crc: i32,
    verbosity: i32,
    dec_buf_base: *mut c_void,
    dec_buf_size: usize,
    fp_callback: *const c_void,
    callback_user_data: *const c_void,
    decoder_memory: *mut c_void,
    decoder_memory_size: usize,
    thread_phase: i32,
) -> isize;

/// Supported compression codecs for Snowdrop archive chunks and TOC data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionCodec {
    None,
    Zlib,
    Deflate,
    Oodle,
}

/// Snowdrop container cipher schemes indexed by `game_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnowdropCipher {
    None,
    Aes192OfbV37,
    Aes192OfbV38,
    XteaDesPcbcV38Alt,
    XteaDesPcbcV41,
    XteaDesPcbcV42,
}

impl SnowdropCipher {
    /// Resolves the cipher scheme from `.sdftoc` `version` and `variant_u16`.
    pub fn from_toc_version(version: u32, variant_u16: u16) -> Option<Self> {
        match version {
            22 | 23 => Some(Self::None),
            37 => Some(Self::Aes192OfbV37),
            38 => Some(if variant_u16 == 0x13 {
                Self::XteaDesPcbcV38Alt
            } else {
                Self::Aes192OfbV38
            }),
            41 => Some(Self::XteaDesPcbcV41),
            42 => Some(Self::XteaDesPcbcV42),
            _ => None,
        }
    }

    /// Resolves the cipher scheme from the numeric `game_id` (`0..=5`).
    pub fn from_game_id(game_id: u8) -> Option<Self> {
        match game_id {
            0 => Some(Self::None),
            1 => Some(Self::Aes192OfbV37),
            2 => Some(Self::Aes192OfbV38),
            3 => Some(Self::XteaDesPcbcV38Alt),
            4 => Some(Self::XteaDesPcbcV41),
            5 => Some(Self::XteaDesPcbcV42),
            _ => None,
        }
    }

    /// Returns the numeric `game_id` (`0..=5`) associated with this cipher.
    pub fn game_id(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Aes192OfbV37 => 1,
            Self::Aes192OfbV38 => 2,
            Self::XteaDesPcbcV38Alt => 3,
            Self::XteaDesPcbcV41 => 4,
            Self::XteaDesPcbcV42 => 5,
        }
    }
}

/// Errors produced during dynamic Oodle loading or payload decompression.
#[derive(Debug, Error)]
pub enum DecompressError {
    #[error("oo2core_9_win64.dll not found in any search path: {searched:?}")]
    OodleDllNotFound { searched: Vec<PathBuf> },
    #[error("failed to load Oodle DLL at {path}: Win32 error {code}")]
    Win32LoadFailed { path: PathBuf, code: u32 },
    #[error("missing export {symbol} in {path}: Win32 error {code}")]
    SymbolNotFound {
        path: PathBuf,
        symbol: &'static str,
        code: u32,
    },
    #[error("OodleLZ_Decompress failed: expected {expected} bytes, got {actual}")]
    OodleDecompressFailed { expected: usize, actual: isize },
    #[error("decompressed size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: usize, actual: usize },
    #[error("invalid decompression input: {0}")]
    InvalidInput(&'static str),
    #[error("failed to read keyfile {path}: {source}")]
    KeyFileIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid keyfile {path}: {reason}")]
    InvalidKeyFile { path: PathBuf, reason: String },
    #[error(
        "missing cipher key '{key_name}' (provide via --keyfile, HUNTER_KEYFILE or hunter-keys.json; see keys.example.json)"
    )]
    MissingKey {
        key_name: &'static str,
        searched: Vec<PathBuf>,
    },
    #[error("stream decompression I/O error: {0}")]
    Io(#[from] std::io::Error),
}

struct OodleHandle {
    module: *mut c_void,
    path: PathBuf,
    decompress_fn: OodleDecompressFn,
}

// SAFETY: `module` is only freed in `Drop` when the last `Arc` drops, and
// `OodleLZ_Decompress` is thread-safe with isolated buffers and `OODLE_DECODE_UNTHREADED`.
unsafe impl Send for OodleHandle {}
unsafe impl Sync for OodleHandle {}

impl Drop for OodleHandle {
    fn drop(&mut self) {
        if !self.module.is_null() {
            // SAFETY: `self.module` was returned by `LoadLibraryW` and is freed once.
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
}

/// Thread-safe handle to a dynamically loaded `oo2core_9_win64.dll` library.
#[derive(Clone)]
pub struct OodleDecoder {
    handle: Arc<OodleHandle>,
}

impl std::fmt::Debug for OodleDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OodleDecoder")
            .field("path", &self.handle.path)
            .finish()
    }
}

impl OodleDecoder {
    /// Discovers and loads `oo2core_9_win64.dll` from `HUNTER_OODLE_DLL`,
    /// the executable directory or the current working directory.
    pub fn load_default() -> Result<Self, DecompressError> {
        let candidates = default_oodle_candidates();
        for candidate in &candidates {
            if candidate.is_file() {
                return Self::from_path(candidate);
            }
        }
        Err(DecompressError::OodleDllNotFound {
            searched: candidates,
        })
    }

    /// Loads `oo2core_9_win64.dll` from an explicit filesystem path.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, DecompressError> {
        let path_ref = path.as_ref();
        let mut wide: Vec<u16> = path_ref.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(DecompressError::InvalidInput(
                "Oodle DLL path contains interior NUL byte",
            ));
        }
        wide.push(0);

        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(DecompressError::Win32LoadFailed {
                path: path_ref.to_path_buf(),
                code,
            });
        }

        // SAFETY: `module` is non-null and symbol name is NUL-terminated ASCII.
        let proc_ptr = unsafe { GetProcAddress(module, c"OodleLZ_Decompress".as_ptr().cast::<u8>()) };
        if proc_ptr.is_null() {
            // SAFETY: Reads error code before releasing `module`.
            let code = unsafe { GetLastError() };
            // SAFETY: `module` is valid and owned locally on this error path.
            unsafe {
                FreeLibrary(module);
            }
            return Err(DecompressError::SymbolNotFound {
                path: path_ref.to_path_buf(),
                symbol: "OodleLZ_Decompress",
                code,
            });
        }

        // SAFETY: `proc_ptr` resolves `OodleLZ_Decompress` in `oo2core_9_win64.dll`.
        let decompress_fn: OodleDecompressFn =
            unsafe { std::mem::transmute::<*const c_void, OodleDecompressFn>(proc_ptr) };

        Ok(Self {
            handle: Arc::new(OodleHandle {
                module,
                path: path_ref.to_path_buf(),
                decompress_fn,
            }),
        })
    }

    /// Returns the filesystem path of the loaded Oodle DLL.
    pub fn dll_path(&self) -> &Path {
        &self.handle.path
    }

    /// Decompresses an Oodle payload into a buffer of `uncompressed_size` bytes.
    pub fn decompress(
        &self,
        compressed: &[u8],
        uncompressed_size: usize,
    ) -> Result<Vec<u8>, DecompressError> {
        if uncompressed_size == 0 {
            return if compressed.is_empty() {
                Ok(Vec::new())
            } else {
                Err(DecompressError::InvalidInput(
                    "zero uncompressed size with non-empty compressed buffer",
                ))
            };
        }
        if uncompressed_size > isize::MAX as usize {
            return Err(DecompressError::InvalidInput(
                "uncompressed size exceeds platform limit",
            ));
        }
        let mut output = Vec::new();
        output.try_reserve_exact(uncompressed_size).map_err(|_| {
            DecompressError::InvalidInput("failed to allocate Oodle output buffer")
        })?;
        output.resize(uncompressed_size, 0);
        let written = self.decompress_into(compressed, &mut output)?;
        if written != uncompressed_size {
            return Err(DecompressError::SizeMismatch {
                expected: uncompressed_size,
                actual: written,
            });
        }
        Ok(output)
    }

    /// Decompresses an Oodle payload into `out`, returning the decoded byte count.
    pub fn decompress_into(
        &self,
        compressed: &[u8],
        out: &mut [u8],
    ) -> Result<usize, DecompressError> {
        if out.is_empty() {
            return if compressed.is_empty() {
                Ok(0)
            } else {
                Err(DecompressError::InvalidInput("empty destination buffer"))
            };
        }
        if compressed.is_empty() {
            return Err(DecompressError::InvalidInput(
                "empty compressed buffer for non-empty destination",
            ));
        }
        if compressed.len() > isize::MAX as usize || out.len() > isize::MAX as usize {
            return Err(DecompressError::InvalidInput(
                "buffer length exceeds Oodle signed length limit",
            ));
        }

        // SAFETY: Both buffers are valid for their byte lengths and non-overlapping.
        let decoded = unsafe {
            (self.handle.decompress_fn)(
                compressed.as_ptr(),
                compressed.len(),
                out.as_mut_ptr(),
                out.len(),
                OODLE_FUZZ_SAFE_YES,
                OODLE_CHECK_CRC_NO,
                OODLE_VERBOSITY_NONE,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
                OODLE_DECODE_UNTHREADED,
            )
        };

        if decoded < 0 || decoded as usize != out.len() {
            return Err(DecompressError::OodleDecompressFailed {
                expected: out.len(),
                actual: decoded,
            });
        }

        Ok(decoded as usize)
    }
}

#[derive(Debug, Clone)]
enum CachedOodleError {
    NotFound(Vec<PathBuf>),
    Win32LoadFailed {
        path: PathBuf,
        code: u32,
    },
    SymbolNotFound {
        path: PathBuf,
        symbol: &'static str,
        code: u32,
    },
    InvalidInput(&'static str),
}

impl CachedOodleError {
    fn from_decompress_error(err: DecompressError) -> Self {
        match err {
            DecompressError::OodleDllNotFound { searched } => Self::NotFound(searched),
            DecompressError::Win32LoadFailed { path, code } => {
                Self::Win32LoadFailed { path, code }
            }
            DecompressError::SymbolNotFound { path, symbol, code } => {
                Self::SymbolNotFound { path, symbol, code }
            }
            DecompressError::InvalidInput(msg) => Self::InvalidInput(msg),
            _ => Self::InvalidInput("unexpected Oodle loader error"),
        }
    }

    fn to_decompress_error(&self) -> DecompressError {
        match self {
            Self::NotFound(searched) => DecompressError::OodleDllNotFound {
                searched: searched.clone(),
            },
            Self::Win32LoadFailed { path, code } => DecompressError::Win32LoadFailed {
                path: path.clone(),
                code: *code,
            },
            Self::SymbolNotFound { path, symbol, code } => DecompressError::SymbolNotFound {
                path: path.clone(),
                symbol,
                code: *code,
            },
            Self::InvalidInput(msg) => DecompressError::InvalidInput(msg),
        }
    }
}

#[derive(Debug, Clone)]
enum CachedKeyError {
    KeyFileIo { path: PathBuf, message: String },
    InvalidKeyFile { path: PathBuf, reason: String },
}

impl CachedKeyError {
    fn from_decompress_error(err: DecompressError) -> Self {
        match err {
            DecompressError::KeyFileIo { path, source } => Self::KeyFileIo {
                path,
                message: source.to_string(),
            },
            DecompressError::InvalidKeyFile { path, reason } => {
                Self::InvalidKeyFile { path, reason }
            }
            other => Self::InvalidKeyFile {
                path: PathBuf::from("<keyfile>"),
                reason: other.to_string(),
            },
        }
    }

    fn to_decompress_error(&self) -> DecompressError {
        match self {
            Self::KeyFileIo { path, message } => DecompressError::KeyFileIo {
                path: path.clone(),
                source: std::io::Error::other(message.clone()),
            },
            Self::InvalidKeyFile { path, reason } => DecompressError::InvalidKeyFile {
                path: path.clone(),
                reason: reason.clone(),
            },
        }
    }
}

/// Stateful decompressor caching lazily loaded Oodle and cipher key ring handles.
#[derive(Debug, Default)]
pub struct Decompressor {
    explicit_oodle_path: Option<PathBuf>,
    explicit_keyfile_path: Option<PathBuf>,
    oodle: OnceLock<Result<OodleDecoder, CachedOodleError>>,
    keys: OnceLock<Result<KeyRing, CachedKeyError>>,
}

impl Decompressor {
    /// Creates a decompressor using default Oodle DLL and keyfile discovery.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a decompressor pinned to a specific Oodle DLL path.
    pub fn with_oodle_path(path: impl Into<PathBuf>) -> Self {
        Self {
            explicit_oodle_path: Some(path.into()),
            explicit_keyfile_path: None,
            oodle: OnceLock::new(),
            keys: OnceLock::new(),
        }
    }

    /// Creates a decompressor pinned to a specific keyfile path.
    pub fn with_keyfile_path(path: impl Into<PathBuf>) -> Self {
        Self {
            explicit_oodle_path: None,
            explicit_keyfile_path: Some(path.into()),
            oodle: OnceLock::new(),
            keys: OnceLock::new(),
        }
    }

    /// Creates a decompressor with optional explicit Oodle DLL and keyfile paths.
    pub fn with_paths(oodle_path: Option<PathBuf>, keyfile_path: Option<PathBuf>) -> Self {
        Self {
            explicit_oodle_path: oodle_path,
            explicit_keyfile_path: keyfile_path,
            oodle: OnceLock::new(),
            keys: OnceLock::new(),
        }
    }

    /// Creates a decompressor with an optional Oodle DLL path and preloaded `KeyRing`.
    pub fn with_keyring(oodle_path: Option<PathBuf>, keys: KeyRing) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(Ok(keys));
        Self {
            explicit_oodle_path: oodle_path,
            explicit_keyfile_path: None,
            oodle: OnceLock::new(),
            keys: cell,
        }
    }

    /// Returns the active Oodle decoder, loading it on first use.
    pub fn oodle(&self) -> Result<&OodleDecoder, DecompressError> {
        let cached = self.oodle.get_or_init(|| {
            let res = match &self.explicit_oodle_path {
                Some(path) => OodleDecoder::from_path(path),
                None => OodleDecoder::load_default(),
            };
            res.map_err(CachedOodleError::from_decompress_error)
        });
        match cached {
            Ok(decoder) => Ok(decoder),
            Err(err) => Err(err.to_decompress_error()),
        }
    }

    /// Returns the active cipher key ring, loading it on first use.
    pub fn keys(&self) -> Result<&KeyRing, DecompressError> {
        let cached = self.keys.get_or_init(|| {
            KeyRing::load(self.explicit_keyfile_path.as_deref())
                .map_err(CachedKeyError::from_decompress_error)
        });
        match cached {
            Ok(ring) => Ok(ring),
            Err(err) => Err(err.to_decompress_error()),
        }
    }

    /// Decrypts a Snowdrop payload in place using this decompressor's key ring.
    pub fn decrypt(&self, cipher: SnowdropCipher, buf: &mut [u8]) -> Result<(), DecompressError> {
        if cipher == SnowdropCipher::None {
            return Ok(());
        }
        let keys = self.keys()?;
        decrypt_snowdrop_payload(cipher, keys, buf)
    }

    /// Decompresses `data` according to `codec`, validating `expected_size` when provided.
    pub fn decompress(
        &self,
        codec: CompressionCodec,
        data: &[u8],
        expected_size: Option<usize>,
    ) -> Result<Vec<u8>, DecompressError> {
        match codec {
            CompressionCodec::None => {
                if let Some(expected) = expected_size {
                    if data.len() != expected {
                        return Err(DecompressError::SizeMismatch {
                            expected,
                            actual: data.len(),
                        });
                    }
                }
                Ok(data.to_vec())
            }
            CompressionCodec::Zlib => decompress_zlib(data, expected_size),
            CompressionCodec::Deflate => decompress_deflate(data, expected_size),
            CompressionCodec::Oodle => {
                let expected = expected_size.ok_or(DecompressError::InvalidInput(
                    "Oodle decompression requires an explicit uncompressed size",
                ))?;
                self.oodle()?.decompress(data, expected)
            }
        }
    }
}

/// Decompresses a zlib-framed buffer (`0x78 ...` header + Adler32 trailer).
pub fn decompress_zlib(
    compressed: &[u8],
    expected_size: Option<usize>,
) -> Result<Vec<u8>, DecompressError> {
    let mut decoder = ZlibDecoder::new(compressed);
    read_stream(&mut decoder, expected_size)
}

/// Decompresses a raw deflate stream without zlib framing.
pub fn decompress_deflate(
    compressed: &[u8],
    expected_size: Option<usize>,
) -> Result<Vec<u8>, DecompressError> {
    let mut decoder = DeflateDecoder::new(compressed);
    read_stream(&mut decoder, expected_size)
}

/// Decrypts a Snowdrop TOC or chunk page buffer in place using `keys` for `cipher`.
pub fn decrypt_snowdrop_payload(
    cipher: SnowdropCipher,
    keys: &KeyRing,
    buf: &mut [u8],
) -> Result<(), DecompressError> {
    keys.decrypt(cipher, buf)
}

fn decrypt_xtea_block_le(block8: &mut [u8; 8], xtea_key: &[u32; 4]) {
    let mut v0 = u32::from_le_bytes([block8[0], block8[1], block8[2], block8[3]]);
    let mut v1 = u32::from_le_bytes([block8[4], block8[5], block8[6], block8[7]]);
    let mut sum = XTEA_DELTA.wrapping_mul(XTEA_ROUNDS);
    for _ in 0..XTEA_ROUNDS {
        let k1 = xtea_key[((sum >> 11) & 3) as usize];
        let step1 = (((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)) ^ (sum.wrapping_add(k1));
        v1 = v1.wrapping_sub(step1);
        sum = sum.wrapping_sub(XTEA_DELTA);
        let k0 = xtea_key[(sum & 3) as usize];
        let step0 = (((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ (sum.wrapping_add(k0));
        v0 = v0.wrapping_sub(step0);
    }
    block8[0..4].copy_from_slice(&v0.to_le_bytes());
    block8[4..8].copy_from_slice(&v1.to_le_bytes());
}

fn decrypt_xtea_des_pcbc(buf: &mut [u8], xtea_key: &[u32; 4], key8: &[u8; 8], iv8: &[u8; 8]) {
    let aligned_len = buf.len() & !7;
    if aligned_len == 0 {
        return;
    }

    if let Some((first, _)) = buf.split_first_chunk_mut::<8>() {
        decrypt_xtea_block_le(first, xtea_key);
    }

    let des = Des::new(key8.into());
    let mut prev = u64::from_le_bytes(*iv8);
    for chunk in buf[..aligned_len].as_chunks_mut::<8>().0 {
        let c_bytes: [u8; 8] = [
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ];
        let c_val = u64::from_le_bytes(c_bytes);
        let mut block = GenericArray::from(c_bytes);
        des.decrypt_block(&mut block);
        let d_bytes: [u8; 8] = block.into();
        let p_val = u64::from_le_bytes(d_bytes) ^ prev;
        chunk.copy_from_slice(&p_val.to_le_bytes());
        prev = c_val ^ p_val;
    }
}

fn decrypt_aes_192_ofb_head(buf: &mut [u8], key24: &[u8; 24], iv16: &[u8; 16]) {
    let head_len = buf.len().min(AES_OFB_HEAD_LIMIT);
    if head_len == 0 {
        return;
    }
    let cipher = Aes192::new(key24.into());
    let mut feedback = GenericArray::clone_from_slice(iv16);
    for chunk in buf[..head_len].chunks_mut(16) {
        cipher.encrypt_block(&mut feedback);
        for (dst, keystream) in chunk.iter_mut().zip(feedback.iter()) {
            *dst ^= *keystream;
        }
    }
}

const STREAM_PREALLOC_CAP: usize = 16 * 1024 * 1024;

fn read_stream<R: Read>(
    reader: &mut R,
    expected_size: Option<usize>,
) -> Result<Vec<u8>, DecompressError> {
    let mut out = match expected_size {
        Some(cap) => Vec::with_capacity(cap.min(STREAM_PREALLOC_CAP)),
        None => Vec::new(),
    };
    if let Some(expected) = expected_size {
        let limit = (expected as u64).saturating_add(1);
        reader.take(limit).read_to_end(&mut out)?;
        if out.len() != expected {
            return Err(DecompressError::SizeMismatch {
                expected,
                actual: out.len(),
            });
        }
    } else {
        reader.read_to_end(&mut out)?;
    }
    Ok(out)
}

fn default_oodle_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(env_path) = std::env::var("HUNTER_OODLE_DLL") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            candidates.push(dir.join(OODLE_DLL_NAME));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(OODLE_DLL_NAME));
    }
    candidates
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::{DeflateEncoder, ZlibEncoder};
    use flate2::Compression;

    use super::*;

    type OodleCompressFn = unsafe extern "C" fn(
        compressor: i32,
        raw_buf: *const u8,
        raw_len: usize,
        comp_buf: *mut u8,
        level: i32,
        opts: *const c_void,
        dict_base: *const c_void,
        lrm: *const c_void,
        scratch: *mut c_void,
        scratch_size: usize,
    ) -> isize;

    fn encrypt_xtea_block_le(block8: &mut [u8; 8], xtea_key: &[u32; 4]) {
        let mut v0 = u32::from_le_bytes(block8[0..4].try_into().unwrap());
        let mut v1 = u32::from_le_bytes(block8[4..8].try_into().unwrap());
        let mut sum = 0u32;
        for _ in 0..XTEA_ROUNDS {
            let k0 = xtea_key[(sum & 3) as usize];
            let step0 = (((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ (sum.wrapping_add(k0));
            v0 = v0.wrapping_add(step0);
            sum = sum.wrapping_add(XTEA_DELTA);
            let k1 = xtea_key[((sum >> 11) & 3) as usize];
            let step1 = (((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)) ^ (sum.wrapping_add(k1));
            v1 = v1.wrapping_add(step1);
        }
        block8[0..4].copy_from_slice(&v0.to_le_bytes());
        block8[4..8].copy_from_slice(&v1.to_le_bytes());
    }

    #[test]
    fn zlib_and_deflate_roundtrip() {
        let payload = b"Snowdrop archive zlib & raw deflate test payload 1234567890!";

        let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib_enc.write_all(payload).unwrap();
        let zlib_bytes = zlib_enc.finish().unwrap();
        let decoded_zlib = decompress_zlib(&zlib_bytes, Some(payload.len())).unwrap();
        assert_eq!(decoded_zlib, payload);

        let mut def_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        def_enc.write_all(payload).unwrap();
        let def_bytes = def_enc.finish().unwrap();
        let decoded_def = decompress_deflate(&def_bytes, Some(payload.len())).unwrap();
        assert_eq!(decoded_def, payload);
    }

    #[test]
    fn xtea_des_pcbc_v41_roundtrip_with_synthetic_keys() {
        let xtea_key: [u32; 4] = [0x0102_0304, 0x0506_0708, 0x090A_0B0C, 0x0D0E_0F10];
        let des_key: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let des_iv: [u8; 8] = [0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01];
        let keys = KeyRing::empty()
            .with_xtea(xtea_key)
            .with_des_pcbc_v41(des_key, des_iv);

        let plaintext = b"0123456789abcdefXYZ".to_vec();
        let mut buf = plaintext.clone();
        let aligned_len = buf.len() & !7;
        let des = Des::new(&des_key.into());
        let mut prev = u64::from_le_bytes(des_iv);
        for chunk in buf[..aligned_len].as_chunks_mut::<8>().0 {
            let p_val = u64::from_le_bytes(*chunk);
            let mut block = GenericArray::from((p_val ^ prev).to_le_bytes());
            des.encrypt_block(&mut block);
            let c_bytes: [u8; 8] = block.into();
            let c_val = u64::from_le_bytes(c_bytes);
            chunk.copy_from_slice(&c_bytes);
            prev = c_val ^ p_val;
        }
        let first: &mut [u8; 8] = (&mut buf[0..8]).try_into().unwrap();
        encrypt_xtea_block_le(first, &xtea_key);

        decrypt_snowdrop_payload(SnowdropCipher::XteaDesPcbcV41, &keys, &mut buf).unwrap();
        assert_eq!(buf, plaintext);
    }

    #[test]
    fn aes_192_ofb_only_touches_first_0x100_bytes() {
        let keys = KeyRing::empty().with_aes_ofb_v37([0x24u8; 24], [0x16u8; 16]);
        let plaintext = vec![0x5Au8; 0x140];
        let mut buf = plaintext.clone();
        decrypt_snowdrop_payload(SnowdropCipher::Aes192OfbV37, &keys, &mut buf).unwrap();
        assert_ne!(&buf[..0x100], &plaintext[..0x100]);
        assert_eq!(&buf[0x100..], &plaintext[0x100..]);
        decrypt_snowdrop_payload(SnowdropCipher::Aes192OfbV37, &keys, &mut buf).unwrap();
        assert_eq!(buf, plaintext);
    }

    #[test]
    fn keyring_json_parses_validates_lengths_and_reports_missing_keys() {
        let json = r#"{
            "xtea": "01000000020000000300000004000000",
            "aes_ofb_v37": {
                "key": "00112233445566778899aabbccddeeff0011223344556677",
                "iv": "ffeeddccbbaa99887766554433221100"
            },
            "des_pcbc_v41": {
                "key": "0123456789abcdef",
                "iv": "fedcba9876543210"
            }
        }"#;
        let keys = KeyRing::from_json_str(json).expect("valid synthetic keyfile");
        assert_eq!(keys.xtea(), Some([1, 2, 3, 4]));
        assert!(keys.aes_ofb_v37().is_some());
        assert!(keys.des_pcbc_v41().is_some());
        assert!(keys.des_pcbc_v42().is_none());

        let mut buf = [0u8; 16];
        let err = decrypt_snowdrop_payload(SnowdropCipher::XteaDesPcbcV42, &keys, &mut buf)
            .unwrap_err();
        assert!(matches!(
            err,
            DecompressError::MissingKey {
                key_name: "des_pcbc_v42",
                ..
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("--keyfile") && msg.contains("HUNTER_KEYFILE"));
        assert!(msg.contains("hunter-keys.json") && msg.contains("keys.example.json"));

        let bad_len = r#"{"xtea": "010203"}"#;
        assert!(matches!(
            KeyRing::from_json_str(bad_len),
            Err(DecompressError::InvalidKeyFile { .. })
        ));

        let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("keys.example.json");
        let example = KeyRing::from_file(&example_path).expect("keys.example.json should parse");
        assert_eq!(example.xtea(), Some([0, 0, 0, 0]));
        assert!(example.aes_ofb_v37().is_some());
        assert!(example.aes_ofb_v38().is_some());
        assert!(example.des_pcbc_v38_alt().is_some());
        assert!(example.des_pcbc_v41().is_some());
        assert!(example.des_pcbc_v42().is_some());
    }

    #[test]
    fn oodle_missing_path_returns_error() {
        let err = OodleDecoder::from_path("__nonexistent_oo2core_9_win64.dll").unwrap_err();
        assert!(matches!(err, DecompressError::Win32LoadFailed { .. }));

        let decompressor = Decompressor::with_oodle_path("__nonexistent_oo2core_9_win64.dll");
        let cached_err = decompressor.oodle().unwrap_err();
        assert!(matches!(
            cached_err,
            DecompressError::Win32LoadFailed { code, .. } if code != 0
        ));
    }

    #[test]
    #[ignore = "requires user-supplied oo2core_9_win64.dll"]
    fn oodle_dll_loads_and_decompresses_kraken() {
        let decoder = OodleDecoder::load_default().expect("Oodle DLL should load");
        assert!(decoder.dll_path().is_file());

        // SAFETY: `decoder.handle.module` is a valid loaded `oo2core_9_win64.dll`.
        let comp_sym =
            unsafe { GetProcAddress(decoder.handle.module, c"OodleLZ_Compress".as_ptr().cast::<u8>()) };
        assert!(!comp_sym.is_null());
        // SAFETY: `comp_sym` is `OodleLZ_Compress`.
        let compress: OodleCompressFn =
            unsafe { std::mem::transmute::<*const c_void, OodleCompressFn>(comp_sym) };

        let payload = b"Snowdrop Oodle Kraken roundtrip verification payload! ".repeat(16);
        let mut comp_buf = vec![0u8; payload.len() + 4096];
        // SAFETY: Buffers are valid for their lengths; compressor 8 = Kraken, level 4 = Normal.
        let comp_len = unsafe {
            compress(
                8,
                payload.as_ptr(),
                payload.len(),
                comp_buf.as_mut_ptr(),
                4,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
            )
        };
        assert!(comp_len > 0);
        comp_buf.truncate(comp_len as usize);

        let decompressor = Decompressor::new();
        let roundtrip = decompressor
            .decompress(CompressionCodec::Oodle, &comp_buf, Some(payload.len()))
            .unwrap();
        assert_eq!(roundtrip, payload);
    }
}
