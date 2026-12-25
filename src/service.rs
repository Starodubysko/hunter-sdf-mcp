//! Snowdrop archive service caching opened `.sdftoc` indices and
//! running search, inspection, extraction and asset export.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use serde::Serialize;
use thiserror::Error;

use crate::formats::{
    convert_to_dds, detect_format, export_gltf_embedded, export_obj, export_png_preview,
    export_skeleton_json, inspect_material, inspect_model, inspect_texture_header, parse_model,
    BinaryValueFormat, BinaryValueNode, DetectedAssetFormat, FormatError, MaterialInfo,
    MaterialTextureBinding, ModelMetadata, RgbaChannelStats, TextureMetadata,
};
use crate::sdf::index::atomic_replace_file;
use crate::sdf::{
    discover_tocs as sdf_discover_tocs, ArchiveOptions, AssetKind, ReaderError, SdfArchive,
    SdfEntry, SdfError, SearchQuery, DEFAULT_MAX_ENTRY_BYTES,
};

const DEFAULT_SEARCH_LIMIT: usize = 50;
const DEFAULT_ARCHIVE_CACHE_CAPACITY: usize = 8;
const INSPECT_PEEK_BYTES: usize = 64 * 1024;
const TOP_EXTENSIONS_LIMIT: usize = 25;
const TEXT_PREVIEW_MAX_BYTES: usize = 2048;
static EXPORT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors raised by `HunterService` operations.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("game directory not specified; pass --game-dir, provide game_dir or set HUNTER_DEFAULT_GAME_DIR")]
    MissingGameDir,
    #[error("path not found: {0}")]
    PathNotFound(PathBuf),
    #[error("no .sdftoc archives found under {0}")]
    NoTocsFound(PathBuf),
    #[error("directory {dir} contains {count} .sdftoc archives; specify an explicit .sdftoc path")]
    AmbiguousTocDirectory { dir: PathBuf, count: usize },
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("archive error: {0}")]
    Sdf(#[from] SdfError),
    #[error("asset decode/export error: {0}")]
    Format(#[from] FormatError),
    #[error("filesystem I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Configuration for `HunterService` archive discovery and caching.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    default_game_dir: Option<PathBuf>,
    oodle_dll: Option<PathBuf>,
    keyfile_path: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    disk_cache: bool,
    memory_cache_capacity: usize,
    max_entry_bytes: usize,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl ServiceConfig {
    /// Reads `HUNTER_DEFAULT_GAME_DIR`, `HUNTER_OODLE_DLL`, `HUNTER_KEYFILE` and `HUNTER_CACHE_DIR`.
    pub fn from_env() -> Self {
        let default_game_dir = env_non_empty("HUNTER_DEFAULT_GAME_DIR").map(PathBuf::from);
        let oodle_dll = env_non_empty("HUNTER_OODLE_DLL").map(PathBuf::from);
        let keyfile_path = env_non_empty("HUNTER_KEYFILE").map(PathBuf::from);
        let cache_dir = env_non_empty("HUNTER_CACHE_DIR").map(PathBuf::from);
        Self {
            default_game_dir,
            oodle_dll,
            keyfile_path,
            cache_dir,
            disk_cache: true,
            memory_cache_capacity: DEFAULT_ARCHIVE_CACHE_CAPACITY,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        }
    }

    pub fn with_default_game_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.default_game_dir = Some(dir.into());
        self
    }

    pub fn with_oodle_dll(mut self, path: impl Into<PathBuf>) -> Self {
        self.oodle_dll = Some(path.into());
        self
    }

    pub fn with_keyfile_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.keyfile_path = Some(path.into());
        self
    }

    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    pub fn with_disk_cache(mut self, enabled: bool) -> Self {
        self.disk_cache = enabled;
        self
    }

    /// Sets maximum number of opened archives retained in memory (0 disables in-memory caching).
    pub fn with_memory_cache_capacity(mut self, capacity: usize) -> Self {
        self.memory_cache_capacity = capacity;
        self
    }

    /// Sets the per-entry uncompressed memory budget used when extracting assets.
    pub fn with_max_entry_bytes(mut self, max_bytes: usize) -> Self {
        self.max_entry_bytes = max_bytes;
        self
    }

    pub fn default_game_dir(&self) -> Option<&Path> {
        self.default_game_dir.as_deref()
    }

    pub fn oodle_dll(&self) -> Option<&Path> {
        self.oodle_dll.as_deref()
    }

    pub fn keyfile_path(&self) -> Option<&Path> {
        self.keyfile_path.as_deref()
    }

    pub fn disk_cache(&self) -> bool {
        self.disk_cache
    }

    pub fn memory_cache_capacity(&self) -> usize {
        self.memory_cache_capacity
    }

    pub fn max_entry_bytes(&self) -> usize {
        self.max_entry_bytes
    }
}

/// Pattern matching mode for `HunterService::search`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    #[default]
    Substring,
    Glob,
    Regex,
}

impl FromStr for SearchMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "substring" | "sub" | "contains" => Ok(Self::Substring),
            "glob" | "wildcard" => Ok(Self::Glob),
            "regex" | "re" => Ok(Self::Regex),
            other => Err(format!(
                "invalid search mode \"{other}\" (expected substring, glob or regex)"
            )),
        }
    }
}

/// Texture output format selector for `HunterService::export_texture`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextureExportFormat {
    Dds,
    Png,
    Both,
}

impl FromStr for TextureExportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dds" => Ok(Self::Dds),
            "png" => Ok(Self::Png),
            "both" | "all" => Ok(Self::Both),
            other => Err(format!(
                "invalid texture export format \"{other}\" (expected dds, png or both)"
            )),
        }
    }
}

/// Model output format selector for `HunterService::export_model`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelExportFormat {
    Obj,
    Gltf,
    Skeleton,
    All,
}

impl FromStr for ModelExportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "obj" => Ok(Self::Obj),
            "gltf" => Ok(Self::Gltf),
            "skeleton" | "skel" | "json" => Ok(Self::Skeleton),
            "all" => Ok(Self::All),
            other => Err(format!(
                "invalid model export format \"{other}\" (expected obj, gltf, skeleton or all)"
            )),
        }
    }
}

/// Entry target accepting either a virtual archive path or numeric TOC entry ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntrySelector {
    Path(String),
    Id(u32),
}

impl EntrySelector {
    /// Parses `"id:<n>"`, `"#<n>"` or an arbitrary virtual path (numeric strings
    /// are matched as paths first and fall back to numeric IDs on lookup).
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed
            .strip_prefix("id:")
            .or_else(|| trimmed.strip_prefix("ID:"))
            .or_else(|| trimmed.strip_prefix('#'))
        {
            if let Ok(id) = rest.trim().parse::<u32>() {
                return Self::Id(id);
            }
        }
        Self::Path(trimmed.to_string())
    }
}

/// Builder-style query options for `HunterService::search`.
#[derive(Debug, Clone)]
pub struct SearchOptions {
    toc_path: Option<PathBuf>,
    game_dir: Option<PathBuf>,
    pattern: Option<String>,
    mode: SearchMode,
    extension: Option<String>,
    kind: Option<AssetKind>,
    offset: usize,
    limit: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            toc_path: None,
            game_dir: None,
            pattern: None,
            mode: SearchMode::Substring,
            extension: None,
            kind: None,
            offset: 0,
            limit: DEFAULT_SEARCH_LIMIT,
        }
    }
}

impl SearchOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_toc_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.toc_path = Some(path.into());
        self
    }

    pub fn with_game_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.game_dir = Some(path.into());
        self
    }

    pub fn with_pattern(mut self, pattern: impl Into<String>) -> Self {
        let s = pattern.into();
        self.pattern = if s.is_empty() { None } else { Some(s) };
        self
    }

    pub fn with_mode(mut self, mode: SearchMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_extension(mut self, ext: impl Into<String>) -> Self {
        let cleaned = ext.into().trim_start_matches('.').to_string();
        self.extension = if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        };
        self
    }

    pub fn with_kind(mut self, kind: AssetKind) -> Self {
        self.kind = Some(kind);
        self
    }

    pub fn with_offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }

    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

/// Single discovered `.sdftoc` entry returned by `discover_tocs`.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredToc {
    path: String,
    relative_path: String,
    module: String,
    file_size: u64,
    sdfdata_count: usize,
}

impl DiscoveredToc {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }

    pub fn module(&self) -> &str {
        &self.module
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn sdfdata_count(&self) -> usize {
        self.sdfdata_count
    }
}

/// Response returned by `HunterService::discover_tocs`.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoverTocsReport {
    game_dir: String,
    total_tocs: usize,
    tocs: Vec<DiscoveredToc>,
}

impl DiscoverTocsReport {
    pub fn game_dir(&self) -> &str {
        &self.game_dir
    }

    pub fn total_tocs(&self) -> usize {
        self.total_tocs
    }

    pub fn tocs(&self) -> &[DiscoveredToc] {
        &self.tocs
    }
}

/// File extension frequency entry inside `TocStatsReport`.
#[derive(Debug, Clone, Serialize)]
pub struct ExtensionCount {
    extension: String,
    count: usize,
}

impl ExtensionCount {
    pub fn extension(&self) -> &str {
        &self.extension
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

/// Summary statistics for one `.sdftoc` archive.
#[derive(Debug, Clone, Serialize)]
pub struct TocStatsReport {
    toc_path: String,
    data_dir: String,
    version: u32,
    game_id: u8,
    from_cache: bool,
    entry_count: usize,
    encrypted_entries: usize,
    compressed_entries: usize,
    total_uncompressed_bytes: u64,
    total_compressed_bytes: u64,
    embedded_header_count: u32,
    dds_table_count: u32,
    locales: Vec<String>,
    c_layer_tags: Vec<String>,
    kind_counts: BTreeMap<String, usize>,
    top_extensions: Vec<ExtensionCount>,
}

impl TocStatsReport {
    pub fn toc_path(&self) -> &str {
        &self.toc_path
    }

    pub fn data_dir(&self) -> &str {
        &self.data_dir
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn game_id(&self) -> u8 {
        self.game_id
    }

    pub fn from_cache(&self) -> bool {
        self.from_cache
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    pub fn encrypted_entries(&self) -> usize {
        self.encrypted_entries
    }

    pub fn compressed_entries(&self) -> usize {
        self.compressed_entries
    }

    pub fn total_uncompressed_bytes(&self) -> u64 {
        self.total_uncompressed_bytes
    }

    pub fn total_compressed_bytes(&self) -> u64 {
        self.total_compressed_bytes
    }

    pub fn locales(&self) -> &[String] {
        &self.locales
    }

    pub fn c_layer_tags(&self) -> &[String] {
        &self.c_layer_tags
    }

    pub fn kind_counts(&self) -> &BTreeMap<String, usize> {
        &self.kind_counts
    }

    pub fn top_extensions(&self) -> &[ExtensionCount] {
        &self.top_extensions
    }
}

/// Single matched archive entry returned by `HunterService::search`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    toc_path: String,
    id: u32,
    path: String,
    kind: String,
    extension: Option<String>,
    uncompressed_size: u64,
    compressed_size: u64,
    chunk_count: usize,
    is_encrypted: bool,
    has_embedded_header: bool,
}

impl SearchHit {
    pub fn toc_path(&self) -> &str {
        &self.toc_path
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }

    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }
}

/// Paginated search report across one or multiple `.sdftoc` archives.
#[derive(Debug, Clone, Serialize)]
pub struct SearchReport {
    searched_tocs: Vec<String>,
    total_matches: usize,
    offset: usize,
    limit: usize,
    returned: usize,
    hits: Vec<SearchHit>,
}

impl SearchReport {
    pub fn searched_tocs(&self) -> &[String] {
        &self.searched_tocs
    }

    pub fn total_matches(&self) -> usize {
        self.total_matches
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn returned(&self) -> usize {
        self.returned
    }

    pub fn hits(&self) -> &[SearchHit] {
        &self.hits
    }
}

/// Metadata for one `.sdfdata` chunk belonging to an inspected entry.
#[derive(Debug, Clone, Serialize)]
pub struct ChunkSummary {
    pkg_id: u16,
    package_file: String,
    offset: u64,
    compressed_size: u64,
    uncompressed_size: u64,
    page_count: usize,
    is_encrypted: bool,
    is_compressed: bool,
}

/// Material/binary-value summary omitting duplicate root payloads.
#[derive(Debug, Clone, Serialize)]
pub struct MaterialInspectSummary {
    format: BinaryValueFormat,
    version: Option<u32>,
    parent: Option<String>,
    shader_file: Option<String>,
    textures: Vec<MaterialTextureBinding>,
    property_keys: Vec<String>,
    properties: BTreeMap<String, BinaryValueNode>,
}

impl MaterialInspectSummary {
    fn from_info(info: &MaterialInfo) -> Self {
        let property_keys = info.properties().keys().cloned().collect();
        Self {
            format: info.format(),
            version: info.version(),
            parent: info.parent().map(str::to_owned),
            shader_file: info.shader_file().map(str::to_owned),
            textures: info.textures().to_vec(),
            property_keys,
            properties: info.properties().clone(),
        }
    }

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

    pub fn property_keys(&self) -> &[String] {
        &self.property_keys
    }
}

/// UTF-8 text preview returned by `HunterService::inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct TextInspectSummary {
    byte_len: usize,
    line_count: usize,
    truncated: bool,
    preview: String,
}

impl TextInspectSummary {
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub fn line_count(&self) -> usize {
        self.line_count
    }

    pub fn preview(&self) -> &str {
        &self.preview
    }
}

/// Raw binary header preview returned by `HunterService::inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct BinaryInspectSummary {
    byte_len: usize,
    magic_hex: String,
    magic_ascii: String,
}

impl BinaryInspectSummary {
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub fn magic_hex(&self) -> &str {
        &self.magic_hex
    }

    pub fn magic_ascii(&self) -> &str {
        &self.magic_ascii
    }
}

/// Decoded asset-type-specific inspection details.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "detected_type", rename_all = "snake_case")]
pub enum InspectDetails {
    Texture(TextureMetadata),
    Model(ModelMetadata),
    Material(MaterialInspectSummary),
    Text(TextInspectSummary),
    Binary(BinaryInspectSummary),
}

/// Inspection report returned by `HunterService::inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    toc_path: String,
    entry_id: u32,
    path: String,
    kind: String,
    extension: Option<String>,
    uncompressed_size: u64,
    compressed_size: u64,
    assembled_size: usize,
    is_encrypted: bool,
    header_index: Option<u32>,
    embedded_header_size: usize,
    chunks: Vec<ChunkSummary>,
    details: InspectDetails,
    decode_warning: Option<String>,
}

impl InspectReport {
    pub fn toc_path(&self) -> &str {
        &self.toc_path
    }

    pub fn entry_id(&self) -> u32 {
        self.entry_id
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn assembled_size(&self) -> usize {
        self.assembled_size
    }

    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }

    pub fn chunks(&self) -> &[ChunkSummary] {
        &self.chunks
    }

    pub fn details(&self) -> &InspectDetails {
        &self.details
    }

    pub fn decode_warning(&self) -> Option<&str> {
        self.decode_warning.as_deref()
    }
}

/// Descriptor for a single exported file on disk.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedFile {
    format: String,
    path: String,
    bytes: usize,
}

impl ExportedFile {
    pub fn format(&self) -> &str {
        &self.format
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Result returned by `HunterService::extract_raw`.
#[derive(Debug, Clone, Serialize)]
pub struct ExtractRawReport {
    toc_path: String,
    entry_id: u32,
    entry_path: String,
    output_path: String,
    bytes_written: usize,
    embedded_header_bytes: usize,
    chunk_count: usize,
}

impl ExtractRawReport {
    pub fn entry_id(&self) -> u32 {
        self.entry_id
    }

    pub fn entry_path(&self) -> &str {
        &self.entry_path
    }

    pub fn output_path(&self) -> &str {
        &self.output_path
    }

    pub fn bytes_written(&self) -> usize {
        self.bytes_written
    }
}

/// Result returned by `HunterService::export_texture`.
#[derive(Debug, Clone, Serialize)]
pub struct ExportTextureReport {
    toc_path: String,
    entry_id: u32,
    entry_path: String,
    width: u32,
    height: u32,
    depth: u32,
    array_size: u32,
    mip_count: u32,
    dxgi_format: u32,
    dxgi_format_name: String,
    channel_stats: Option<RgbaChannelStats>,
    files_written: Vec<ExportedFile>,
}

impl ExportTextureReport {
    pub fn entry_id(&self) -> u32 {
        self.entry_id
    }

    pub fn entry_path(&self) -> &str {
        &self.entry_path
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn mip_count(&self) -> u32 {
        self.mip_count
    }

    pub fn dxgi_format_name(&self) -> &str {
        &self.dxgi_format_name
    }

    pub fn files_written(&self) -> &[ExportedFile] {
        &self.files_written
    }
}

/// Result returned by `HunterService::export_model`.
#[derive(Debug, Clone, Serialize)]
pub struct ExportModelReport {
    toc_path: String,
    entry_id: u32,
    entry_path: String,
    version: u8,
    mesh_count: usize,
    bone_count: usize,
    total_vertices: usize,
    total_triangles: usize,
    files_written: Vec<ExportedFile>,
}

impl ExportModelReport {
    pub fn entry_id(&self) -> u32 {
        self.entry_id
    }

    pub fn entry_path(&self) -> &str {
        &self.entry_path
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn mesh_count(&self) -> usize {
        self.mesh_count
    }

    pub fn bone_count(&self) -> usize {
        self.bone_count
    }

    pub fn total_vertices(&self) -> usize {
        self.total_vertices
    }

    pub fn total_triangles(&self) -> usize {
        self.total_triangles
    }

    pub fn files_written(&self) -> &[ExportedFile] {
        &self.files_written
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TocFileStamp {
    size: u64,
    modified: Option<SystemTime>,
}

impl TocFileStamp {
    fn from_path(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

struct CachedArchiveEntry {
    stamp: TocFileStamp,
    archive: Arc<SdfArchive>,
    last_used: u64,
}

#[derive(Default)]
struct ArchiveCache {
    entries: HashMap<String, CachedArchiveEntry>,
    clock: u64,
}

impl ArchiveCache {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get_if_fresh(&mut self, key: &str, stamp: &TocFileStamp) -> Option<Arc<SdfArchive>> {
        let stale = self.entries.get(key)?.stamp != *stamp;
        if stale {
            self.entries.remove(key);
            return None;
        }
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        let entry = self.entries.get_mut(key)?;
        entry.last_used = tick;
        Some(Arc::clone(&entry.archive))
    }

    fn insert_lru(
        &mut self,
        key: String,
        stamp: TocFileStamp,
        archive: Arc<SdfArchive>,
        capacity: usize,
    ) {
        if capacity == 0 {
            self.entries.clear();
            return;
        }
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        self.entries.insert(
            key,
            CachedArchiveEntry {
                stamp,
                archive,
                last_used: tick,
            },
        );
        while self.entries.len() > capacity {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&victim);
        }
    }
}

/// Stateful service caching opened `SdfArchive` indices across calls.
pub struct HunterService {
    config: ServiceConfig,
    archives: Mutex<ArchiveCache>,
}

impl Default for HunterService {
    fn default() -> Self {
        Self::new()
    }
}

impl HunterService {
    /// Creates a service configured from environment variables with `.hmci` disk caching enabled.
    pub fn new() -> Self {
        Self::with_config(ServiceConfig::from_env())
    }

    /// Creates a service using explicit `ServiceConfig`.
    pub fn with_config(config: ServiceConfig) -> Self {
        Self {
            config,
            archives: Mutex::new(ArchiveCache::default()),
        }
    }

    /// Returns the active service configuration.
    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Returns the number of archives currently retained in the in-memory cache.
    pub fn cached_archive_count(&self) -> usize {
        self.archives
            .lock()
            .map(|guard| guard.len())
            .unwrap_or(0)
    }

    /// Finds `.sdftoc` files inside `game_dir` or the configured default game directory.
    pub fn discover_tocs(
        &self,
        game_dir: Option<&Path>,
    ) -> Result<DiscoverTocsReport, ServiceError> {
        let root = game_dir
            .map(Path::to_path_buf)
            .or_else(|| self.config.default_game_dir.clone())
            .ok_or(ServiceError::MissingGameDir)?;
        if !root.exists() {
            return Err(ServiceError::PathNotFound(root));
        }

        let found = sdf_discover_tocs(&root)?;
        let mut tocs = Vec::with_capacity(found.len());
        for toc_path in found {
            let relative = toc_path
                .strip_prefix(&root)
                .unwrap_or(&toc_path)
                .to_string_lossy()
                .replace('\\', "/");
            let module = relative
                .split('/')
                .next()
                .filter(|s| !s.is_empty() && !s.ends_with(".sdftoc"))
                .unwrap_or("root")
                .to_string();
            let file_size = fs::metadata(&toc_path).map(|m| m.len()).unwrap_or(0);
            let sdfdata_count = toc_path
                .parent()
                .map(count_sdfdata_files)
                .unwrap_or(0);
            tocs.push(DiscoveredToc {
                path: path_to_string(&toc_path),
                relative_path: relative,
                module,
                file_size,
                sdfdata_count,
            });
        }

        Ok(DiscoverTocsReport {
            game_dir: path_to_string(&root),
            total_tocs: tocs.len(),
            tocs,
        })
    }

    /// Returns archive header metadata, locales, asset kind counts and top extensions.
    pub fn toc_stats(&self, toc_path: &Path) -> Result<TocStatsReport, ServiceError> {
        let archive = self.open_archive(toc_path)?;

        let mut encrypted_entries = 0usize;
        let mut compressed_entries = 0usize;
        let mut total_uncompressed_bytes = 0u64;
        let mut total_compressed_bytes = 0u64;
        let mut kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut ext_counts: HashMap<String, usize> = HashMap::new();

        for entry in archive.entries() {
            if entry.is_encrypted() {
                encrypted_entries += 1;
            }
            if entry.chunks().iter().any(|c| c.is_compressed()) {
                compressed_entries += 1;
            }
            total_uncompressed_bytes =
                total_uncompressed_bytes.saturating_add(entry.uncompressed_size());
            total_compressed_bytes =
                total_compressed_bytes.saturating_add(entry.compressed_size());
            *kind_counts
                .entry(entry.kind().as_str().to_string())
                .or_insert(0) += 1;

            let ext_key = entry
                .extension()
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_else(|| "<none>".to_string());
            *ext_counts.entry(ext_key).or_insert(0) += 1;
        }

        let mut ext_vec: Vec<ExtensionCount> = ext_counts
            .into_iter()
            .map(|(extension, count)| ExtensionCount { extension, count })
            .collect();
        ext_vec.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.extension.cmp(&b.extension)));
        ext_vec.truncate(TOP_EXTENSIONS_LIMIT);

        Ok(TocStatsReport {
            toc_path: path_to_string(archive.toc_path()),
            data_dir: path_to_string(archive.data_dir()),
            version: archive.version(),
            game_id: archive.game_id(),
            from_cache: archive.from_cache(),
            entry_count: archive.entry_count(),
            encrypted_entries,
            compressed_entries,
            total_uncompressed_bytes,
            total_compressed_bytes,
            embedded_header_count: archive.embedded_header_count(),
            dds_table_count: archive.dds_table_count(),
            locales: archive.locales().to_vec(),
            c_layer_tags: archive.c_layer_tags().to_vec(),
            kind_counts,
            top_extensions: ext_vec,
        })
    }

    /// Searches one `.sdftoc` or all discovered TOCs inside a directory.
    pub fn search(&self, options: &SearchOptions) -> Result<SearchReport, ServiceError> {
        let toc_paths = self.resolve_search_tocs(
            options.toc_path.as_deref(),
            options.game_dir.as_deref(),
        )?;

        let mut base_query = SearchQuery::new();
        if let Some(pat) = options.pattern.as_deref() {
            base_query = match options.mode {
                SearchMode::Substring => base_query.with_substring(pat),
                SearchMode::Glob => base_query.with_glob(pat),
                SearchMode::Regex => base_query.with_regex(pat),
            };
        }
        if let Some(ext) = options.extension.as_deref() {
            base_query = base_query.with_extension(ext);
        }
        if let Some(kind) = options.kind {
            base_query = base_query.with_kind(kind);
        }

        let mut searched_tocs = Vec::with_capacity(toc_paths.len());
        let mut total_matches = 0usize;
        let mut hits = Vec::new();

        for toc_path in toc_paths {
            let archive = self.open_archive(&toc_path)?;
            let toc_str = path_to_string(archive.toc_path());
            searched_tocs.push(toc_str.clone());

            let local_offset = options.offset.saturating_sub(total_matches);
            let local_limit = options.limit.saturating_sub(hits.len());
            let query = base_query
                .clone()
                .with_offset(local_offset)
                .with_limit(local_limit);

            let res = archive.search(&query)?;
            total_matches += res.total_matches();
            for entry in res.into_entries() {
                hits.push(SearchHit {
                    toc_path: toc_str.clone(),
                    id: entry.id(),
                    path: entry.path().to_string(),
                    kind: entry.kind().as_str().to_string(),
                    extension: entry.extension().map(str::to_owned),
                    uncompressed_size: entry.uncompressed_size(),
                    compressed_size: entry.compressed_size(),
                    chunk_count: entry.chunks().len(),
                    is_encrypted: entry.is_encrypted(),
                    has_embedded_header: entry.header_index().is_some(),
                });
            }
        }

        let returned = hits.len();
        Ok(SearchReport {
            searched_tocs,
            total_matches,
            offset: options.offset,
            limit: options.limit,
            returned,
            hits,
        })
    }

    /// Inspects entry chunk layout and decodes texture, model, material, text or binary metadata.
    pub fn inspect(
        &self,
        toc_path: &Path,
        target: &EntrySelector,
    ) -> Result<InspectReport, ServiceError> {
        let archive = self.open_archive(toc_path)?;
        let entry = resolve_entry(&archive, target)?;
        let embedded_header_size = entry
            .header_index()
            .and_then(|idx| archive.dds_header(idx))
            .map_or(0, <[u8]>::len);
        let uncomp_usize = usize::try_from(entry.uncompressed_size())
            .map_err(|_| ServiceError::Sdf(SdfError::Reader(ReaderError::SizeOverflow(entry.path().to_string()))))?;
        let declared_assembled_size = embedded_header_size
            .checked_add(uncomp_usize)
            .ok_or_else(|| ServiceError::Sdf(SdfError::Reader(ReaderError::SizeOverflow(entry.path().to_string()))))?;

        let prefix = archive.read_entry_prefix(entry, INSPECT_PEEK_BYTES)?;
        let (details, decode_warning) =
            classify_and_decode_entry(&archive, entry, &prefix, declared_assembled_size)?;

        let chunks = entry
            .chunks()
            .iter()
            .map(|c| {
                let pkg_path = archive.package_path(c.pkg_id());
                let pkg_name = pkg_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string();
                ChunkSummary {
                    pkg_id: c.pkg_id(),
                    package_file: pkg_name,
                    offset: c.offset(),
                    compressed_size: c.compressed_size(),
                    uncompressed_size: c.uncompressed_size(),
                    page_count: c.pages().len(),
                    is_encrypted: c.is_encrypted(),
                    is_compressed: c.is_compressed(),
                }
            })
            .collect();

        Ok(InspectReport {
            toc_path: path_to_string(archive.toc_path()),
            entry_id: entry.id(),
            path: entry.path().to_string(),
            kind: entry.kind().as_str().to_string(),
            extension: entry.extension().map(str::to_owned),
            uncompressed_size: entry.uncompressed_size(),
            compressed_size: entry.compressed_size(),
            assembled_size: declared_assembled_size,
            is_encrypted: entry.is_encrypted(),
            header_index: entry.header_index(),
            embedded_header_size,
            chunks,
            details,
            decode_warning,
        })
    }

    /// Extracts assembled asset bytes (embedded header and chunks) to a file or directory.
    pub fn extract_raw(
        &self,
        toc_path: &Path,
        target: &EntrySelector,
        out_path_or_dir: &Path,
        preserve_path: Option<bool>,
    ) -> Result<ExtractRawReport, ServiceError> {
        let archive = self.open_archive(toc_path)?;
        let entry = resolve_entry(&archive, target)?;
        let embedded_header_bytes = entry
            .header_index()
            .and_then(|idx| archive.dds_header(idx))
            .map_or(0, <[u8]>::len);
        let chunk_count = entry.chunks().len();
        let raw = archive.read_entry_raw(entry)?;

        let use_dir = match preserve_path {
            Some(flag) => flag,
            None => should_treat_as_directory(out_path_or_dir),
        };
        let dest = if use_dir {
            out_path_or_dir.join(resolve_safe_relative_path(entry.path())?)
        } else {
            out_path_or_dir.to_path_buf()
        };

        write_bytes_atomic(&dest, &raw)?;

        Ok(ExtractRawReport {
            toc_path: path_to_string(archive.toc_path()),
            entry_id: entry.id(),
            entry_path: entry.path().to_string(),
            output_path: path_to_string(&dest),
            bytes_written: raw.len(),
            embedded_header_bytes,
            chunk_count,
        })
    }

    /// Decodes a Snowdrop texture (`STF\x02` or `DDS `) and writes `.dds`, `.png` or both.
    pub fn export_texture(
        &self,
        toc_path: &Path,
        target: &EntrySelector,
        out_dir: &Path,
        format: TextureExportFormat,
        preserve_path: bool,
    ) -> Result<ExportTextureReport, ServiceError> {
        let archive = self.open_archive(toc_path)?;
        let entry = resolve_entry(&archive, target)?;
        let raw = archive.read_entry_raw(entry)?;

        let meta = inspect_texture_header(&raw, raw.len())?;
        let stem_base = build_export_base(out_dir, entry.path(), preserve_path)?;
        let mut pending: Vec<(&str, PathBuf, Vec<u8>)> = Vec::new();
        let mut channel_stats = None;

        if matches!(format, TextureExportFormat::Dds | TextureExportFormat::Both) {
            let dds_bytes = convert_to_dds(&raw)?;
            let dds_path = with_suffix(&stem_base, ".dds");
            pending.push(("dds", dds_path, dds_bytes));
        }

        if matches!(format, TextureExportFormat::Png | TextureExportFormat::Both) {
            let (png_bytes, _, stats) = export_png_preview(&raw, None)?;
            let png_path = with_suffix(&stem_base, ".png");
            channel_stats = Some(stats);
            pending.push(("png", png_path, png_bytes));
        }

        let files_written = commit_staged_exports(pending)?;

        Ok(ExportTextureReport {
            toc_path: path_to_string(archive.toc_path()),
            entry_id: entry.id(),
            entry_path: entry.path().to_string(),
            width: meta.width(),
            height: meta.height(),
            depth: meta.depth(),
            array_size: meta.array_size(),
            mip_count: meta.mip_count(),
            dxgi_format: meta.dxgi_format(),
            dxgi_format_name: meta.dxgi_name().to_string(),
            channel_stats,
            files_written,
        })
    }

    /// Decodes a Snowdrop `MMB` model and writes `.obj`, `.gltf`, `.skeleton.json` or all.
    pub fn export_model(
        &self,
        toc_path: &Path,
        target: &EntrySelector,
        out_dir: &Path,
        format: ModelExportFormat,
        preserve_path: bool,
    ) -> Result<ExportModelReport, ServiceError> {
        let archive = self.open_archive(toc_path)?;
        let entry = resolve_entry(&archive, target)?;
        let raw = archive.read_entry_raw(entry)?;

        let model = parse_model(&raw)?;
        let meta = model.metadata();
        let stem_base = build_export_base(out_dir, entry.path(), preserve_path)?;
        let mut pending: Vec<(&str, PathBuf, Vec<u8>)> = Vec::new();

        if matches!(format, ModelExportFormat::Obj | ModelExportFormat::All) {
            let obj_text = export_obj(&model);
            let obj_path = with_suffix(&stem_base, ".obj");
            pending.push(("obj", obj_path, obj_text.into_bytes()));
        }

        if matches!(format, ModelExportFormat::Gltf | ModelExportFormat::All) {
            let gltf_text = export_gltf_embedded(&model)?;
            let gltf_path = with_suffix(&stem_base, ".gltf");
            pending.push(("gltf", gltf_path, gltf_text.into_bytes()));
        }

        if matches!(
            format,
            ModelExportFormat::Skeleton | ModelExportFormat::All
        ) {
            let skel_json = export_skeleton_json(&model)?;
            let skel_path = with_suffix(&stem_base, ".skeleton.json");
            pending.push(("skeleton", skel_path, skel_json.into_bytes()));
        }

        let files_written = commit_staged_exports(pending)?;

        Ok(ExportModelReport {
            toc_path: path_to_string(archive.toc_path()),
            entry_id: entry.id(),
            entry_path: entry.path().to_string(),
            version: meta.version(),
            mesh_count: meta.mesh_count(),
            bone_count: meta.bone_count(),
            total_vertices: meta.total_vertices(),
            total_triangles: meta.total_triangles(),
            files_written,
        })
    }

    fn open_archive(&self, requested: &Path) -> Result<Arc<SdfArchive>, ServiceError> {
        let resolved = self.resolve_single_toc(requested)?;
        let key = cache_key(&resolved);
        let stamp = TocFileStamp::from_path(&resolved)?;
        let mem_cap = self.config.memory_cache_capacity;

        if mem_cap > 0 {
            if let Ok(mut guard) = self.archives.lock() {
                if let Some(existing) = guard.get_if_fresh(&key, &stamp) {
                    return Ok(existing);
                }
            }
        }

        let mut opts = ArchiveOptions::new()
            .with_disk_cache(self.config.disk_cache)
            .with_max_entry_bytes(self.config.max_entry_bytes);
        if let Some(dll) = &self.config.oodle_dll {
            opts = opts.with_oodle_dll(dll);
        }
        if let Some(keyfile) = &self.config.keyfile_path {
            opts = opts.with_keyfile(keyfile);
        }
        if let Some(dir) = &self.config.cache_dir {
            opts = opts.with_cache_dir(dir);
        }

        let archive = Arc::new(SdfArchive::open_with_options(&resolved, opts)?);
        if mem_cap > 0 {
            if let Ok(mut guard) = self.archives.lock() {
                guard.insert_lru(key, stamp, Arc::clone(&archive), mem_cap);
            }
        }
        Ok(archive)
    }

    fn resolve_single_toc(&self, requested: &Path) -> Result<PathBuf, ServiceError> {
        let path = self.resolve_existing_path(requested, None)?;
        if path.is_file() {
            return Ok(path);
        }
        if path.is_dir() {
            let found = sdf_discover_tocs(&path)?;
            return match found.len() {
                0 => Err(ServiceError::NoTocsFound(path)),
                1 => Ok(found.into_iter().next().expect("single toc")),
                count => Err(ServiceError::AmbiguousTocDirectory { dir: path, count }),
            };
        }
        Err(ServiceError::PathNotFound(path))
    }

    fn resolve_search_tocs(
        &self,
        toc_path: Option<&Path>,
        game_dir: Option<&Path>,
    ) -> Result<Vec<PathBuf>, ServiceError> {
        if let Some(req) = toc_path {
            let resolved = self.resolve_existing_path(req, game_dir)?;
            if resolved.is_file() {
                return Ok(vec![resolved]);
            }
            if resolved.is_dir() {
                let found = sdf_discover_tocs(&resolved)?;
                if found.is_empty() {
                    return Err(ServiceError::NoTocsFound(resolved));
                }
                return Ok(found);
            }
            return Err(ServiceError::PathNotFound(resolved));
        }

        let root = game_dir
            .map(Path::to_path_buf)
            .or_else(|| self.config.default_game_dir.clone())
            .ok_or(ServiceError::MissingGameDir)?;
        if !root.exists() {
            return Err(ServiceError::PathNotFound(root));
        }
        let found = sdf_discover_tocs(&root)?;
        if found.is_empty() {
            return Err(ServiceError::NoTocsFound(root));
        }
        Ok(found)
    }

    fn resolve_existing_path(
        &self,
        requested: &Path,
        fallback_root: Option<&Path>,
    ) -> Result<PathBuf, ServiceError> {
        if requested.exists() {
            return Ok(requested.to_path_buf());
        }
        if !requested.is_absolute() {
            if let Some(base) = fallback_root.or(self.config.default_game_dir.as_deref()) {
                let candidate = base.join(requested);
                if candidate.exists() {
                    return Ok(candidate);
                }
            }
        }
        Err(ServiceError::PathNotFound(requested.to_path_buf()))
    }
}

fn resolve_entry<'a>(
    archive: &'a SdfArchive,
    target: &EntrySelector,
) -> Result<&'a SdfEntry, ServiceError> {
    match target {
        EntrySelector::Id(id) => archive
            .entry_by_id(*id)
            .ok_or_else(|| ServiceError::Sdf(SdfError::EntryNotFound(format!("id:{id}")))),
        EntrySelector::Path(path) => {
            if let Some(entry) = archive.entry_by_path(path) {
                return Ok(entry);
            }
            if !path.is_empty() && path.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(id) = path.parse::<u32>() {
                    if let Some(entry) = archive.entry_by_id(id) {
                        return Ok(entry);
                    }
                }
            }
            Err(ServiceError::Sdf(SdfError::EntryNotFound(path.clone())))
        }
    }
}

fn classify_and_decode_entry(
    archive: &SdfArchive,
    entry: &SdfEntry,
    prefix: &[u8],
    declared_len: usize,
) -> Result<(InspectDetails, Option<String>), ServiceError> {
    match detect_format(prefix) {
        DetectedAssetFormat::Texture => match inspect_texture_header(prefix, declared_len) {
            Ok(meta) => Ok((InspectDetails::Texture(meta), None)),
            Err(err) => Ok((
                InspectDetails::Binary(make_binary_summary(prefix, declared_len)),
                Some(err.to_string()),
            )),
        },
        DetectedAssetFormat::Model => {
            let owned;
            let raw = if declared_len <= prefix.len() {
                prefix
            } else {
                owned = archive.read_entry_raw(entry)?;
                &owned
            };
            match inspect_model(raw) {
                Ok(meta) => Ok((InspectDetails::Model(meta), None)),
                Err(err) => Ok((
                    InspectDetails::Binary(make_binary_summary(raw, raw.len())),
                    Some(err.to_string()),
                )),
            }
        }
        DetectedAssetFormat::Material => {
            let owned;
            let raw = if declared_len <= prefix.len() {
                prefix
            } else {
                owned = archive.read_entry_raw(entry)?;
                &owned
            };
            match inspect_material(raw) {
                Ok(info) => Ok((
                    InspectDetails::Material(MaterialInspectSummary::from_info(&info)),
                    None,
                )),
                Err(err) => Ok((
                    InspectDetails::Binary(make_binary_summary(raw, raw.len())),
                    Some(err.to_string()),
                )),
            }
        }
        DetectedAssetFormat::Text => Ok((
            InspectDetails::Text(make_text_summary(prefix, declared_len)),
            None,
        )),
        DetectedAssetFormat::Binary => Ok((
            InspectDetails::Binary(make_binary_summary(prefix, declared_len)),
            None,
        )),
    }
}

fn make_text_summary(sample: &[u8], total_byte_len: usize) -> TextInspectSummary {
    let text = String::from_utf8_lossy(sample);
    let line_count = text.lines().count();
    let truncated = total_byte_len > sample.len() || text.len() > TEXT_PREVIEW_MAX_BYTES;
    let preview = if text.len() > TEXT_PREVIEW_MAX_BYTES {
        let mut end = TEXT_PREVIEW_MAX_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &text[..end])
    } else if total_byte_len > sample.len() {
        format!("{text}...")
    } else {
        text.into_owned()
    };
    TextInspectSummary {
        byte_len: total_byte_len,
        line_count,
        truncated,
        preview,
    }
}

fn make_binary_summary(sample: &[u8], total_byte_len: usize) -> BinaryInspectSummary {
    let head = &sample[..sample.len().min(16)];
    let mut magic_hex = String::with_capacity(head.len() * 2);
    let mut magic_ascii = String::with_capacity(head.len());
    for &b in head {
        use std::fmt::Write as _;
        let _ = write!(&mut magic_hex, "{b:02x}");
        let ch = if (0x20..=0x7E).contains(&b) {
            b as char
        } else {
            '.'
        };
        magic_ascii.push(ch);
    }
    BinaryInspectSummary {
        byte_len: total_byte_len,
        magic_hex,
        magic_ascii,
    }
}

fn should_treat_as_directory(path: &Path) -> bool {
    if path.is_dir() {
        return true;
    }
    let s = path.to_string_lossy();
    if s.ends_with('/') || s.ends_with('\\') {
        return true;
    }
    path.extension().is_none()
}

fn resolve_safe_relative_path(virtual_path: &str) -> Result<PathBuf, ServiceError> {
    if virtual_path.contains('\0') {
        return Err(ServiceError::InvalidArgument(
            "virtual asset path contains a null byte".to_string(),
        ));
    }
    if virtual_path.starts_with('/') || virtual_path.starts_with('\\') {
        return Err(ServiceError::InvalidArgument(format!(
            "unsafe rooted virtual path: {virtual_path}"
        )));
    }
    for comp in Path::new(virtual_path).components() {
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        ) {
            return Err(ServiceError::InvalidArgument(format!(
                "unsafe virtual path traversal or prefix: {virtual_path}"
            )));
        }
    }

    let mut out = PathBuf::new();
    for raw_seg in virtual_path.split(['/', '\\']) {
        let trimmed = raw_seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if has_windows_drive_prefix(trimmed) {
            return Err(ServiceError::InvalidArgument(format!(
                "unsafe drive prefix in virtual path: {virtual_path}"
            )));
        }
        if trimmed == ".." {
            return Err(ServiceError::InvalidArgument(format!(
                "unsafe parent directory traversal in virtual path: {virtual_path}"
            )));
        }
        if trimmed == "." {
            continue;
        }
        // Windows strips trailing dots and spaces, so reject segments that collapse to empty or dots.
        let cleaned_raw = trimmed.trim_end_matches(['.', ' ']);
        if cleaned_raw.is_empty() || cleaned_raw == "." || cleaned_raw == ".." {
            return Err(ServiceError::InvalidArgument(format!(
                "unsafe path segment in virtual path: {virtual_path}"
            )));
        }

        let sanitized = guard_windows_reserved_name(sanitize_filename_segment(cleaned_raw));
        let mut comps = Path::new(&sanitized).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(part)), None) => out.push(part),
            _ => {
                return Err(ServiceError::InvalidArgument(format!(
                    "unsafe path segment in virtual path: {virtual_path}"
                )));
            }
        }
    }

    if out.as_os_str().is_empty() {
        return Err(ServiceError::InvalidArgument(
            "empty virtual asset path".to_string(),
        ));
    }
    if !out
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(ServiceError::InvalidArgument(format!(
            "unsafe resolved virtual path: {virtual_path}"
        )));
    }
    Ok(out)
}

fn has_windows_drive_prefix(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn guard_windows_reserved_name(segment: String) -> String {
    let base = segment.split('.').next().unwrap_or("");
    let upper = base.to_ascii_uppercase();
    let is_reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        format!("_{segment}")
    } else {
        segment
    }
}

fn sanitize_filename_segment(segment: &str) -> String {
    segment
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect()
}

fn short_path_hash(virtual_path: &str) -> u32 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let trimmed = virtual_path.trim_start_matches(['/', '\\']);
    let mut hash = FNV_OFFSET;
    for &b in trimmed.as_bytes() {
        let norm = if b == b'\\' {
            b'/'
        } else {
            b.to_ascii_lowercase()
        };
        hash ^= norm as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    (hash ^ (hash >> 32)) as u32
}

fn build_export_base(
    out_dir: &Path,
    virtual_path: &str,
    preserve_path: bool,
) -> Result<PathBuf, ServiceError> {
    let clean = resolve_safe_relative_path(virtual_path)?;
    let raw_stem = clean
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("asset");
    let stem = guard_windows_reserved_name(raw_stem.to_string());

    if preserve_path {
        let mut dir = out_dir.to_path_buf();
        if let Some(parent) = clean.parent() {
            for comp in parent.components() {
                if let Component::Normal(part) = comp {
                    dir.push(part);
                }
            }
        }
        Ok(dir.join(stem))
    } else {
        let suffix = short_path_hash(virtual_path);
        Ok(out_dir.join(format!("{stem}_{suffix:08x}")))
    }
}

fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn commit_staged_exports(
    pending: Vec<(&str, PathBuf, Vec<u8>)>,
) -> Result<Vec<ExportedFile>, ServiceError> {
    let mut written = Vec::with_capacity(pending.len());
    for (format, dest, bytes) in pending {
        write_bytes_atomic(&dest, &bytes)?;
        written.push(ExportedFile {
            format: format.to_string(),
            path: path_to_string(&dest),
            bytes: bytes.len(),
        });
    }
    Ok(written)
}

fn write_bytes_atomic(dest: &Path, data: &[u8]) -> Result<(), ServiceError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let seq = EXPORT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let write_res = (|| -> io::Result<()> {
        use std::io::Write;
        let mut file = fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ServiceError::Io(err));
    }
    if let Err(err) = atomic_replace_file(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(ServiceError::Io(err));
    }
    Ok(())
}

fn count_sdfdata_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sdfdata"))
        })
        .count()
}

fn cache_key(path: &Path) -> String {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_relative_path_accepts_normal_virtual_paths() {
        let p = resolve_safe_relative_path("blue/baked/textures/hero_d.dds")
            .expect("normal path should succeed");
        assert_eq!(p, PathBuf::from("blue").join("baked").join("textures").join("hero_d.dds"));

        let reserved = resolve_safe_relative_path("assets/CON.dds").expect("reserved guarded");
        assert_eq!(reserved, PathBuf::from("assets").join("_CON.dds"));
    }

    #[test]
    fn safe_relative_path_rejects_traversal_and_prefixes() {
        let bad_paths = [
            "",
            "/",
            "\\",
            "/etc/passwd",
            r"\Windows\System32\cmd.exe",
            "../../escape.bin",
            "a/b/../../../escape.bin",
            r"a\..\escape.bin",
            "C:\\Windows\\evil.dll",
            "c:evil.dll",
            "a/C:evil.dll",
            r"\\server\share\evil.bin",
            "//server/share/evil.bin",
            r"\\?\C:\evil.bin",
            "dir/...",
            "dir/.. ",
            "dir/null\0byte.bin",
        ];
        for bad in bad_paths {
            assert!(
                resolve_safe_relative_path(bad).is_err(),
                "expected rejection for unsafe path: {bad:?}"
            );
        }
    }

    #[test]
    fn build_export_base_respects_preserve_path_and_rejects_traversal() {
        let out = Path::new("out_root");
        let flat_a = build_export_base(out, "a/b/tex.dds", false).expect("flat export base a");
        let flat_b = build_export_base(out, "c/d/tex.dds", false).expect("flat export base b");
        assert_eq!(flat_a.parent(), Some(out));
        assert_eq!(flat_b.parent(), Some(out));
        assert_ne!(flat_a, flat_b);
        assert_eq!(
            flat_a,
            build_export_base(out, "a/b/tex.dds", false).expect("flat export deterministic")
        );

        let nested = build_export_base(out, "a/b/tex.dds", true).expect("nested export base");
        assert_eq!(nested, out.join("a").join("b").join("tex"));

        assert!(build_export_base(out, "../evil.dds", true).is_err());
        assert!(build_export_base(out, r"C:\evil.dds", true).is_err());
        assert!(build_export_base(out, r"\\host\share\evil.dds", true).is_err());
    }

    #[test]
    fn discover_tocs_requires_explicit_or_env_game_dir() {
        let cfg = ServiceConfig::from_env()
            .with_disk_cache(false)
            .with_memory_cache_capacity(0);
        let service = HunterService::with_config(ServiceConfig {
            default_game_dir: None,
            ..cfg
        });
        let err = service
            .discover_tocs(None)
            .expect_err("missing game dir should fail");
        assert!(matches!(err, ServiceError::MissingGameDir));
    }
}
