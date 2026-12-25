//! Snowdrop `.sdftoc` / `.sdfdata` archive reader, search index and discovery.

pub mod index;
pub mod reader;
pub mod toc;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

pub use index::{IndexError, SearchQuery, SearchResult};
pub use reader::{discover_tocs, AssetPayload, ReaderError, DEFAULT_MAX_ENTRY_BYTES};
pub use toc::{AssetKind, ChunkPages, SdfChunk, SdfEntry, SdfTocHeader, TocError};

use crate::decompress::{DecompressError, KeyRing};
use index::{default_cache_dir, load_cached_index, save_cached_index, SdfIndex};
use reader::PackageReader;
use toc::parse_sdftoc;

/// Errors returned when opening or reading from a Snowdrop SDF archive.
#[derive(Debug, Error)]
pub enum SdfError {
    #[error("failed to read .sdftoc file {path}: {source}")]
    TocIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Toc(#[from] TocError),
    #[error(transparent)]
    Index(#[from] IndexError),
    #[error(transparent)]
    Reader(#[from] ReaderError),
    #[error(transparent)]
    Decompress(#[from] DecompressError),
    #[error("archive entry not found: {0}")]
    EntryNotFound(String),
}

/// Configuration options for opening an `SdfArchive`.
#[derive(Debug, Clone)]
pub struct ArchiveOptions {
    oodle_dll_path: Option<PathBuf>,
    keyfile_path: Option<PathBuf>,
    use_disk_cache: bool,
    cache_dir: Option<PathBuf>,
    max_entry_bytes: usize,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            oodle_dll_path: None,
            keyfile_path: None,
            use_disk_cache: true,
            cache_dir: None,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        }
    }
}

impl ArchiveOptions {
    /// Creates default archive options with on-disk TOC caching enabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a custom `oo2core_9_win64.dll` path for Oodle decompression.
    pub fn with_oodle_dll(mut self, path: impl Into<PathBuf>) -> Self {
        self.oodle_dll_path = Some(path.into());
        self
    }

    /// Pins a custom JSON keyfile path for encrypted Snowdrop archives.
    pub fn with_keyfile(mut self, path: impl Into<PathBuf>) -> Self {
        self.keyfile_path = Some(path.into());
        self
    }

    /// Enables or disables loading/storing the parsed TOC index cache on disk.
    pub fn with_disk_cache(mut self, enabled: bool) -> Self {
        self.use_disk_cache = enabled;
        self
    }

    /// Sets the directory used for `.hmci` TOC index cache files.
    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    /// Sets the maximum uncompressed byte budget for extracting a single archive entry.
    pub fn with_max_entry_bytes(mut self, max_bytes: usize) -> Self {
        self.max_entry_bytes = max_bytes;
        self
    }

    pub fn oodle_dll_path(&self) -> Option<&Path> {
        self.oodle_dll_path.as_deref()
    }

    pub fn keyfile_path(&self) -> Option<&Path> {
        self.keyfile_path.as_deref()
    }

    pub fn use_disk_cache(&self) -> bool {
        self.use_disk_cache
    }

    pub fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    pub fn max_entry_bytes(&self) -> usize {
        self.max_entry_bytes
    }
}

/// Target selector accepting either a virtual asset path or numeric entry ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryTarget<'a> {
    Path(&'a str),
    Id(u32),
}

impl<'a> From<&'a str> for EntryTarget<'a> {
    fn from(path: &'a str) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a String> for EntryTarget<'a> {
    fn from(path: &'a String) -> Self {
        Self::Path(path.as_str())
    }
}

impl From<u32> for EntryTarget<'_> {
    fn from(id: u32) -> Self {
        Self::Id(id)
    }
}

/// Loaded Snowdrop archive backed by an indexed `.sdftoc` and `.sdfdata` parts.
pub struct SdfArchive {
    toc_path: PathBuf,
    data_dir: PathBuf,
    header: SdfTocHeader,
    dds_headers: Vec<Vec<u8>>,
    index: SdfIndex,
    reader: PackageReader,
    loaded_from_cache: bool,
}

impl SdfArchive {
    /// Opens a `.sdftoc` archive with default Oodle discovery and disk caching.
    pub fn open(toc_path: impl AsRef<Path>) -> Result<Self, SdfError> {
        Self::open_with_options(toc_path, ArchiveOptions::default())
    }

    /// Opens a `.sdftoc` archive using explicit `ArchiveOptions`.
    pub fn open_with_options(
        toc_path: impl AsRef<Path>,
        options: ArchiveOptions,
    ) -> Result<Self, SdfError> {
        let toc_path = toc_path.as_ref().to_path_buf();
        let data_dir = toc_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let cache_dir = options
            .cache_dir()
            .map(Path::to_path_buf)
            .unwrap_or_else(default_cache_dir);

        let explicit_keys = match options.keyfile_path() {
            Some(path) => Some(KeyRing::from_file(path)?),
            None => None,
        };

        if options.use_disk_cache() {
            if let Some(cached) = load_cached_index(&toc_path, &cache_dir) {
                let reader = PackageReader::new(
                    data_dir.clone(),
                    cached.header.locales(),
                    options.oodle_dll_path().map(Path::to_path_buf),
                    options.keyfile_path().map(Path::to_path_buf),
                    explicit_keys,
                    options.max_entry_bytes(),
                );
                return Ok(Self {
                    toc_path,
                    data_dir,
                    header: cached.header,
                    dds_headers: cached.dds_headers,
                    index: cached.index,
                    reader,
                    loaded_from_cache: true,
                });
            }
        }

        let raw = fs::read(&toc_path).map_err(|source| SdfError::TocIo {
            path: toc_path.clone(),
            source,
        })?;
        let parsed = parse_sdftoc(&raw, explicit_keys.as_ref())?;
        let loaded_keys = explicit_keys.or(parsed.loaded_keys);
        let index = SdfIndex::build(parsed.entries);

        if options.use_disk_cache() {
            let _ = save_cached_index(
                &toc_path,
                &cache_dir,
                &parsed.header,
                &parsed.dds_headers,
                &index,
            );
        }

        let reader = PackageReader::new(
            data_dir.clone(),
            parsed.header.locales(),
            options.oodle_dll_path().map(Path::to_path_buf),
            options.keyfile_path().map(Path::to_path_buf),
            loaded_keys,
            options.max_entry_bytes(),
        );

        Ok(Self {
            toc_path,
            data_dir,
            header: parsed.header,
            dds_headers: parsed.dds_headers,
            index,
            reader,
            loaded_from_cache: false,
        })
    }

    pub fn toc_path(&self) -> &Path {
        &self.toc_path
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn header(&self) -> &SdfTocHeader {
        &self.header
    }

    pub fn version(&self) -> u32 {
        self.header.version()
    }

    pub fn game_id(&self) -> u8 {
        self.header.game_id()
    }

    pub fn toc_uncompressed_size(&self) -> u32 {
        self.header.toc_uncompressed_size()
    }

    pub fn toc_compressed_size(&self) -> u32 {
        self.header.toc_compressed_size()
    }

    pub fn dds_table_count(&self) -> u32 {
        self.header.dds_table_count()
    }

    pub fn embedded_header_count(&self) -> u32 {
        self.header.embedded_header_count()
    }

    pub fn locales(&self) -> &[String] {
        self.header.locales()
    }

    pub fn entry_count(&self) -> usize {
        self.index.entries().len()
    }

    pub fn entries(&self) -> &[SdfEntry] {
        self.index.entries()
    }

    pub fn from_cache(&self) -> bool {
        self.loaded_from_cache
    }

    pub fn c_layer_tags(&self) -> &[String] {
        self.reader.layer_tags()
    }

    pub fn dds_header(&self, index: u32) -> Option<&[u8]> {
        self.dds_headers.get(index as usize).map(Vec::as_slice)
    }

    pub fn package_path(&self, pkg_id: u16) -> PathBuf {
        self.reader.package_path(pkg_id)
    }

    pub fn entry_by_id(&self, id: u32) -> Option<&SdfEntry> {
        self.index.get_by_id(id)
    }

    pub fn entry_by_path(&self, path: &str) -> Option<&SdfEntry> {
        self.index.get_by_path(path)
    }

    /// Resolves an entry by path or numeric ID.
    pub fn entry<'a>(&self, target: impl Into<EntryTarget<'a>>) -> Option<&SdfEntry> {
        match target.into() {
            EntryTarget::Path(path) => self.entry_by_path(path),
            EntryTarget::Id(id) => self.entry_by_id(id),
        }
    }

    /// Searches archive entries using substring, glob, regex, extension or kind filters.
    pub fn search(&self, query: &SearchQuery) -> Result<SearchResult, SdfError> {
        Ok(self.index.search(query)?)
    }

    /// Extracts and assembles raw Snowdrop asset bytes (`header + chunks`) by path or ID.
    pub fn read_raw<'a>(&self, target: impl Into<EntryTarget<'a>>) -> Result<Vec<u8>, SdfError> {
        let entry = self.resolve_entry(target.into())?;
        self.read_entry_raw(entry)
    }

    /// Extracts and preserves separate embedded header and chunk buffers by path or ID.
    pub fn read_asset_payload<'a>(
        &self,
        target: impl Into<EntryTarget<'a>>,
    ) -> Result<AssetPayload, SdfError> {
        let entry = self.resolve_entry(target.into())?;
        self.read_entry_payload(entry)
    }

    /// Extracts and assembles raw Snowdrop asset bytes for a known `SdfEntry`.
    pub fn read_entry_raw(&self, entry: &SdfEntry) -> Result<Vec<u8>, SdfError> {
        Ok(self
            .reader
            .read_entry_bytes(entry, &self.header, &self.dds_headers)?)
    }

    /// Reads at most `max_bytes` from the start of an assembled Snowdrop entry.
    pub fn read_entry_prefix(&self, entry: &SdfEntry, max_bytes: usize) -> Result<Vec<u8>, SdfError> {
        Ok(self
            .reader
            .read_entry_prefix(entry, &self.header, &self.dds_headers, max_bytes)?)
    }

    /// Extracts and preserves separate embedded header and chunk buffers for a known `SdfEntry`.
    pub fn read_entry_payload(&self, entry: &SdfEntry) -> Result<AssetPayload, SdfError> {
        Ok(self
            .reader
            .read_entry_payload(entry, &self.header, &self.dds_headers)?)
    }

    fn resolve_entry(&self, target: EntryTarget<'_>) -> Result<&SdfEntry, SdfError> {
        match target {
            EntryTarget::Path(path) => self
                .entry_by_path(path)
                .ok_or_else(|| SdfError::EntryNotFound(path.to_string())),
            EntryTarget::Id(id) => self
                .entry_by_id(id)
                .ok_or_else(|| SdfError::EntryNotFound(format!("id:{id}"))),
        }
    }
}
