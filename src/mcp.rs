//! JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.
//!
//! Reads newline-delimited JSON-RPC messages from stdin, writes responses to stdout and logs diagnostics to stderr.

use std::fs;
use std::io::{self, BufRead, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::sdf::AssetKind;
use crate::service::{
    EntrySelector, HunterService, ModelExportFormat, SearchMode, SearchOptions,
    TextureExportFormat,
};

const JSONRPC_VERSION: &str = "2.0";
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const SERVER_NAME: &str = "hunter-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

/// Stdio JSON-RPC 2.0 MCP server backed by a cached `HunterService`.
pub struct McpServer {
    service: HunterService,
    verbose: bool,
}

impl McpServer {
    /// Creates an MCP server wrapping the provided `HunterService`.
    pub fn new(service: HunterService) -> Self {
        let verbose = std::env::var("HUNTER_MCP_LOG")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
        Self { service, verbose }
    }

    /// Sets diagnostic logging to `stderr`.
    pub fn with_verbose(mut self, verbose: bool) -> Self {
        self.verbose = verbose;
        self
    }

    /// Returns a shared reference to the underlying `HunterService`.
    pub fn service(&self) -> &HunterService {
        &self.service
    }

    /// Runs the blocking newline-delimited JSON-RPC loop over process stdin/stdout.
    pub fn run_stdio(&self) -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.run_io(stdin.lock(), BufWriter::new(stdout.lock()))
    }

    /// Runs the newline-delimited JSON-RPC loop against arbitrary reader/writer streams.
    pub fn run_io<R: BufRead, W: Write>(&self, mut reader: R, mut writer: W) -> io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(response) = self.handle_line(trimmed) {
                writer.write_all(response.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC line and returns an optional serialized response.
    ///
    /// Notifications (messages without an `id`) return `None`.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                self.log_err(&format!("parse error: {err}"));
                return Some(error_response(Value::Null, ERR_PARSE, format!("Parse error: {err}")));
            }
        };
        self.handle_value(&parsed).map(|v| v.to_string())
    }

    /// Processes a parsed JSON-RPC message and returns an optional response `Value`.
    pub fn handle_value(&self, msg: &Value) -> Option<Value> {
        let obj = match msg.as_object() {
            Some(obj) => obj,
            None => {
                return Some(error_value(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: expected JSON object",
                ));
            }
        };

        let id = obj.get("id").cloned();
        let is_notification = id.is_none();

        let version = obj.get("jsonrpc").and_then(Value::as_str);
        if version != Some(JSONRPC_VERSION) {
            if is_notification {
                return None;
            }
            return Some(error_value(
                id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request: jsonrpc must be \"2.0\"",
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            if is_notification {
                return None;
            }
            return Some(error_value(
                id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request: missing string method",
            ));
        };

        let params = obj.get("params");

        if is_notification {
            self.handle_notification(method);
            return None;
        }

        let req_id = id.unwrap_or(Value::Null);
        match method {
            "initialize" => Some(ok_value(req_id, handle_initialize(params))),
            "ping" => Some(ok_value(req_id, json!({}))),
            "tools/list" => Some(ok_value(req_id, json!({ "tools": tool_definitions() }))),
            "tools/call" => Some(self.handle_tools_call(req_id, params)),
            _ => Some(error_value(
                req_id,
                ERR_METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }

    fn handle_notification(&self, method: &str) {
        if self.verbose {
            self.log_err(&format!("notification: {method}"));
        }
    }

    fn handle_tools_call(&self, req_id: Value, params: Option<&Value>) -> Value {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: expected object with tool name",
            );
        };

        let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing string field \"name\"",
            );
        };

        let empty_map = Map::new();
        let args = match params_obj.get("arguments") {
            None | Some(Value::Null) => &empty_map,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return ok_value(
                    req_id,
                    tool_error("Invalid arguments: expected a JSON object"),
                );
            }
        };

        if self.verbose {
            self.log_err(&format!("tools/call: {name}"));
        }

        let outcome = match name {
            "hunter_discover_tocs" => self.call_discover_tocs(args),
            "hunter_toc_stats" => self.call_toc_stats(args),
            "hunter_search" => self.call_search(args),
            "hunter_inspect" => self.call_inspect(args),
            "hunter_extract_raw" => self.call_extract_raw(args),
            "hunter_export_texture" => self.call_export_texture(args),
            "hunter_export_model" => self.call_export_model(args),
            _ => {
                return error_value(req_id, ERR_INVALID_PARAMS, format!("Unknown tool: {name}"));
            }
        };

        match outcome {
            Ok(data) => ok_value(req_id, tool_ok(data)),
            Err(message) => {
                if self.verbose {
                    self.log_err(&format!("tool error ({name}): {message}"));
                }
                ok_value(req_id, tool_error(message))
            }
        }
    }

    fn call_discover_tocs(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let game_dir = optional_string(args, "game_dir")?;
        let report = self
            .service
            .discover_tocs(game_dir.as_deref().map(Path::new))
            .map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn call_toc_stats(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let toc_path = required_string(args, "toc_path")?;
        let report = self
            .service
            .toc_stats(Path::new(&toc_path))
            .map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn call_search(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let mut opts = SearchOptions::new();

        if let Some(toc_path) = optional_string(args, "toc_path")? {
            opts = opts.with_toc_path(toc_path);
        }
        if let Some(game_dir) = optional_string(args, "game_dir")? {
            opts = opts.with_game_dir(game_dir);
        }
        if let Some(pattern) = optional_string(args, "pattern")? {
            opts = opts.with_pattern(pattern);
        }
        if let Some(mode_str) = optional_string(args, "mode")? {
            let mode = SearchMode::from_str(&mode_str)?;
            opts = opts.with_mode(mode);
        }
        if let Some(ext) = optional_string(args, "extension")? {
            opts = opts.with_extension(ext);
        }
        if let Some(kind_str) = optional_string(args, "kind")? {
            let kind = AssetKind::from_str(&kind_str)?;
            opts = opts.with_kind(kind);
        }
        if let Some(offset) = optional_usize(args, "offset")? {
            opts = opts.with_offset(offset);
        }
        if let Some(limit) = optional_usize(args, "limit")? {
            if limit == 0 {
                return Err("argument \"limit\" must be >= 1".to_string());
            }
            opts = opts.with_limit(limit);
        }

        let report = self.service.search(&opts).map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn call_inspect(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let report = self
            .service
            .inspect(Path::new(&toc_path), &target)
            .map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn call_extract_raw(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let out_path = required_string_any(args, &["out_path", "out_path_or_dir", "out_dir", "output"])?;
        let preserve_path = optional_bool(args, "preserve_path")?;

        let report = self
            .service
            .extract_raw(
                Path::new(&toc_path),
                &target,
                Path::new(&out_path),
                preserve_path,
            )
            .map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn call_export_texture(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let out_dir = required_string(args, "out_dir")?;
        let format = match optional_string(args, "format")? {
            Some(s) => TextureExportFormat::from_str(&s)?,
            None => TextureExportFormat::Both,
        };
        let preserve_path = optional_bool(args, "preserve_path")?.unwrap_or(false);

        let report = self
            .service
            .export_texture(
                Path::new(&toc_path),
                &target,
                Path::new(&out_dir),
                format,
                preserve_path,
            )
            .map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn call_export_model(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let out_dir = required_string(args, "out_dir")?;
        let format = match optional_string(args, "format")? {
            Some(s) => ModelExportFormat::from_str(&s)?,
            None => ModelExportFormat::All,
        };
        let preserve_path = optional_bool(args, "preserve_path")?.unwrap_or(false);

        let report = self
            .service
            .export_model(
                Path::new(&toc_path),
                &target,
                Path::new(&out_dir),
                format,
                preserve_path,
            )
            .map_err(|e| e.to_string())?;
        to_json_value(&report)
    }

    fn log_err(&self, msg: &str) {
        let _ = writeln!(io::stderr(), "[hunter-mcp] {msg}");
    }
}

fn handle_initialize(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(Value::as_object)
        .and_then(|o| o.get("protocolVersion"))
        .and_then(Value::as_str);

    let negotiated = match requested {
        Some(ver) if SUPPORTED_PROTOCOL_VERSIONS.contains(&ver) => ver,
        _ => DEFAULT_PROTOCOL_VERSION,
    };

    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION
        },
        "instructions": "Inspect, search, extract and export Snowdrop .sdftoc/.sdfdata assets including textures, MMB models, skeletons and binary materials."
    })
}

fn ok_value(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result
    })
}

fn error_value(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> String {
    error_value(id, code, message).to_string()
}

fn tool_ok(data: Value) -> Value {
    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": data,
        "isError": false
    })
}

fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message.into()
            }
        ],
        "isError": true
    })
}

fn to_json_value<T: serde::Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| format!("failed to serialize tool response: {e}"))
}

fn required_string(args: &Map<String, Value>, key: &str) -> Result<String, String> {
    required_string_any(args, &[key])
}

fn required_string_any(args: &Map<String, Value>, keys: &[&str]) -> Result<String, String> {
    for &key in keys {
        if let Some(val) = args.get(key) {
            let Some(s) = val.as_str() else {
                return Err(format!("argument \"{key}\" must be a string"));
            };
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(format!("argument \"{key}\" must not be empty"));
            }
            return Ok(trimmed.to_string());
        }
    }
    Err(format!("missing required argument \"{}\"", keys[0]))
}

fn optional_string(args: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(_) => Err(format!("argument \"{key}\" must be a string")),
    }
}

fn optional_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("argument \"{key}\" must be a boolean")),
    }
}

fn optional_usize(args: &Map<String, Value>, key: &str) -> Result<Option<usize>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let Some(v) = n.as_u64() else {
                return Err(format!("argument \"{key}\" must be a non-negative integer"));
            };
            usize::try_from(v)
                .map(Some)
                .map_err(|_| format!("argument \"{key}\" is out of range"))
        }
        Some(_) => Err(format!("argument \"{key}\" must be a non-negative integer")),
    }
}

fn required_entry_selector(args: &Map<String, Value>) -> Result<EntrySelector, String> {
    for key in ["entry", "entry_path_or_id", "entry_path", "entry_id"] {
        if let Some(val) = args.get(key) {
            return match val {
                Value::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        Err(format!("argument \"{key}\" must not be empty"))
                    } else {
                        Ok(EntrySelector::parse(trimmed))
                    }
                }
                Value::Number(n) => {
                    let Some(id) = n.as_u64().and_then(|v| u32::try_from(v).ok()) else {
                        return Err(format!("argument \"{key}\" must be a valid u32 entry ID"));
                    };
                    Ok(EntrySelector::Id(id))
                }
                _ => Err(format!(
                    "argument \"{key}\" must be a virtual asset path string or numeric entry ID"
                )),
            };
        }
    }
    Err("missing required argument \"entry\"".to_string())
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "hunter_discover_tocs",
            "description": "Find Snowdrop .sdftoc archives inside a game directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "game_dir": {
                        "type": "string",
                        "description": "Game root directory. Defaults to HUNTER_DEFAULT_GAME_DIR when set."
                    }
                },
                "required": []
            }
        }),
        json!({
            "name": "hunter_toc_stats",
            "description": "Return header metadata, locales, asset kind counts and top extensions for a .sdftoc archive.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toc_path": {
                        "type": "string",
                        "description": "Path to a .sdftoc file or a module directory containing one .sdftoc."
                    }
                },
                "required": ["toc_path"]
            }
        }),
        json!({
            "name": "hunter_search",
            "description": "Search entries in one .sdftoc or across discovered TOCs in a game directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toc_path": {
                        "type": "string",
                        "description": "Path to a .sdftoc file or directory. Omit to search game_dir or HUNTER_DEFAULT_GAME_DIR."
                    },
                    "game_dir": {
                        "type": "string",
                        "description": "Game root directory used when toc_path is omitted."
                    },
                    "pattern": {
                        "type": "string",
                        "description": "Path filter expression evaluated using mode."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["substring", "glob", "regex"],
                        "description": "Match mode for pattern. Defaults to substring."
                    },
                    "extension": {
                        "type": "string",
                        "description": "File extension filter with or without leading dot (for example dds, mmb or mmaterial)."
                    },
                    "kind": {
                        "type": "string",
                        "enum": [
                            "texture",
                            "model",
                            "material",
                            "skeleton",
                            "animation",
                            "shader",
                            "audio",
                            "localization",
                            "binary_data",
                            "other"
                        ],
                        "description": "Classified Snowdrop asset kind filter."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Matched entries to skip. Defaults to 0."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum matched entries to return. Defaults to 50."
                    }
                },
                "required": []
            }
        }),
        json!({
            "name": "hunter_inspect",
            "description": "Inspect a Snowdrop asset by virtual path or numeric ID, decoding texture, model, skeleton, material, text or binary metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toc_path": {
                        "type": "string",
                        "description": "Path to the .sdftoc archive containing the entry."
                    },
                    "entry": {
                        "type": "string",
                        "description": "Virtual asset path inside the TOC or numeric entry ID (for example 12345 or id:12345)."
                    }
                },
                "required": ["toc_path", "entry"]
            }
        }),
        json!({
            "name": "hunter_extract_raw",
            "description": "Extract assembled asset bytes (embedded header and chunks) to a file or directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toc_path": {
                        "type": "string",
                        "description": "Path to the .sdftoc archive containing the entry."
                    },
                    "entry": {
                        "type": "string",
                        "description": "Virtual asset path inside the TOC or numeric entry ID."
                    },
                    "out_path": {
                        "type": "string",
                        "description": "Destination file path or directory. Directory mode preserves virtual subdirectories."
                    },
                    "preserve_path": {
                        "type": "boolean",
                        "description": "Treat out_path as a directory preserving virtual subdirectories (true) or as a single output file (false)."
                    }
                },
                "required": ["toc_path", "entry", "out_path"]
            }
        }),
        json!({
            "name": "hunter_export_texture",
            "description": "Decode a Snowdrop texture (STF or DDS) and export DDS, PNG or both.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toc_path": {
                        "type": "string",
                        "description": "Path to the .sdftoc archive containing the texture."
                    },
                    "entry": {
                        "type": "string",
                        "description": "Virtual texture path inside the TOC or numeric entry ID."
                    },
                    "out_dir": {
                        "type": "string",
                        "description": "Output directory for exported texture files."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["dds", "png", "both"],
                        "description": "Texture export format. Defaults to both."
                    },
                    "preserve_path": {
                        "type": "boolean",
                        "description": "Mirror the virtual asset directory layout inside out_dir. Defaults to false."
                    }
                },
                "required": ["toc_path", "entry", "out_dir"]
            }
        }),
        json!({
            "name": "hunter_export_model",
            "description": "Decode a Snowdrop MMB model and export OBJ, glTF 2.0, skeleton JSON or all.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toc_path": {
                        "type": "string",
                        "description": "Path to the .sdftoc archive containing the model."
                    },
                    "entry": {
                        "type": "string",
                        "description": "Virtual model path inside the TOC or numeric entry ID."
                    },
                    "out_dir": {
                        "type": "string",
                        "description": "Output directory for exported model files."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["obj", "gltf", "skeleton", "all"],
                        "description": "Model export format. Defaults to all."
                    },
                    "preserve_path": {
                        "type": "boolean",
                        "description": "Mirror the virtual asset directory layout inside out_dir. Defaults to false."
                    }
                },
                "required": ["toc_path", "entry", "out_dir"]
            }
        }),
    ]
}

static REGISTER_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned while reading, validating or updating an MCP client config file.
#[derive(Debug, Error)]
pub enum RegisterError {
    #[error("server name must not be empty")]
    EmptyServerName,
    #[error("executable not found at '{0}'; pass --exe or build the release binary first")]
    ExecutableNotFound(String),
    #[error("failed to resolve current executable path: {0}")]
    CurrentExe(#[source] io::Error),
    #[error("failed to resolve current working directory: {0}")]
    CurrentDir(#[source] io::Error),
    #[error("failed to parse JSON in '{path}': {source}")]
    InvalidJson {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("expected top-level JSON object in '{0}'")]
    InvalidRoot(String),
    #[error("field 'mcpServers' in '{0}' must be a JSON object")]
    InvalidServersField(String),
    #[error("I/O error for '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Outcome of an MCP client registration operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisterAction {
    Registered,
    Unregistered,
    NotFound,
    Preview,
}

/// Options for registering or unregistering Hunter-MCP in an MCP client JSON config.
#[derive(Debug, Clone)]
pub struct RegisterOptions {
    config_path: PathBuf,
    exe_path: Option<PathBuf>,
    game_dir: Option<PathBuf>,
    oodle_dll: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    keyfile: Option<PathBuf>,
    server_name: String,
    unregister: bool,
    dry_run: bool,
}

impl RegisterOptions {
    /// Creates options targeting `config_path` with server key `"hunter"`.
    pub fn new(config_path: impl Into<PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            exe_path: None,
            game_dir: None,
            oodle_dll: None,
            cache_dir: None,
            keyfile: None,
            server_name: "hunter".to_string(),
            unregister: false,
            dry_run: false,
        }
    }

    pub fn with_exe_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.exe_path = Some(path.into());
        self
    }

    pub fn with_game_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.game_dir = Some(path.into());
        self
    }

    pub fn with_oodle_dll(mut self, path: impl Into<PathBuf>) -> Self {
        self.oodle_dll = Some(path.into());
        self
    }

    pub fn with_cache_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(path.into());
        self
    }

    pub fn with_keyfile(mut self, path: impl Into<PathBuf>) -> Self {
        self.keyfile = Some(path.into());
        self
    }

    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    pub fn with_unregister(mut self, unregister: bool) -> Self {
        self.unregister = unregister;
        self
    }

    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }
}

/// Result summary for `register_mcp_config`.
#[derive(Debug, Clone, Serialize)]
pub struct RegisterReport {
    action: RegisterAction,
    config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_path: Option<String>,
    server_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview_json: Option<String>,
}

impl RegisterReport {
    pub fn action(&self) -> RegisterAction {
        self.action
    }

    pub fn config_path(&self) -> &str {
        &self.config_path
    }

    pub fn backup_path(&self) -> Option<&str> {
        self.backup_path.as_deref()
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    pub fn command(&self) -> Option<&str> {
        self.command.as_deref()
    }

    pub fn preview_json(&self) -> Option<&str> {
        self.preview_json.as_deref()
    }
}

/// Adds, updates or removes a Hunter-MCP entry inside `mcpServers` in a client JSON config.
pub fn register_mcp_config(options: &RegisterOptions) -> Result<RegisterReport, RegisterError> {
    let server_name = options.server_name.trim().to_string();
    if server_name.is_empty() {
        return Err(RegisterError::EmptyServerName);
    }

    let config_path = resolve_absolute_path(&options.config_path)?;
    let config_display = config_path.display().to_string();

    let resolved_exe = if options.unregister {
        None
    } else {
        let exe = match &options.exe_path {
            Some(p) => resolve_absolute_path(p)?,
            None => strip_extended_prefix(std::env::current_exe().map_err(RegisterError::CurrentExe)?),
        };
        if !options.dry_run && !exe.is_file() {
            return Err(RegisterError::ExecutableNotFound(exe.display().to_string()));
        }
        Some(exe)
    };

    let config_exists = config_path.is_file();
    let mut root = if config_exists {
        let raw = fs::read_to_string(&config_path).map_err(|source| RegisterError::Io {
            path: config_display.clone(),
            source,
        })?;
        let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw).trim();
        if trimmed.is_empty() {
            Map::new()
        } else {
            let parsed: Value =
                serde_json::from_str(trimmed).map_err(|source| RegisterError::InvalidJson {
                    path: config_display.clone(),
                    source,
                })?;
            match parsed {
                Value::Object(map) => map,
                _ => return Err(RegisterError::InvalidRoot(config_display)),
            }
        }
    } else if options.unregister {
        return Ok(RegisterReport {
            action: RegisterAction::NotFound,
            config_path: config_display,
            backup_path: None,
            server_name,
            command: None,
            preview_json: None,
        });
    } else {
        Map::new()
    };

    let mut servers = match root.remove("mcpServers") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(RegisterError::InvalidServersField(config_display)),
    };

    let command_str = resolved_exe.as_ref().map(|p| p.display().to_string());
    if options.unregister {
        if servers.remove(&server_name).is_none() {
            return Ok(RegisterReport {
                action: RegisterAction::NotFound,
                config_path: config_display,
                backup_path: None,
                server_name,
                command: None,
                preview_json: None,
            });
        }
    } else {
        let mut env_map = Map::new();
        if let Some(dir) = &options.game_dir {
            let abs = resolve_absolute_path(dir)?;
            env_map.insert(
                "HUNTER_DEFAULT_GAME_DIR".to_string(),
                Value::String(abs.display().to_string()),
            );
        }
        if let Some(dll) = &options.oodle_dll {
            let abs = resolve_absolute_path(dll)?;
            env_map.insert(
                "HUNTER_OODLE_DLL".to_string(),
                Value::String(abs.display().to_string()),
            );
        }
        if let Some(cache) = &options.cache_dir {
            let abs = resolve_absolute_path(cache)?;
            env_map.insert(
                "HUNTER_CACHE_DIR".to_string(),
                Value::String(abs.display().to_string()),
            );
        }
        if let Some(keyfile) = &options.keyfile {
            let abs = resolve_absolute_path(keyfile)?;
            env_map.insert(
                "HUNTER_KEYFILE".to_string(),
                Value::String(abs.display().to_string()),
            );
        }

        let mut entry = Map::new();
        entry.insert(
            "args".to_string(),
            Value::Array(vec![Value::String("mcp".to_string())]),
        );
        entry.insert(
            "command".to_string(),
            Value::String(command_str.clone().unwrap_or_default()),
        );
        if !env_map.is_empty() {
            entry.insert("env".to_string(), Value::Object(env_map));
        }
        servers.insert(server_name.clone(), Value::Object(entry));
    }

    root.insert("mcpServers".to_string(), Value::Object(servers));
    let mut formatted =
        serde_json::to_string_pretty(&Value::Object(root)).map_err(|source| {
            RegisterError::InvalidJson {
                path: config_display.clone(),
                source,
            }
        })?;
    formatted.push('\n');

    if options.dry_run {
        return Ok(RegisterReport {
            action: RegisterAction::Preview,
            config_path: config_display,
            backup_path: None,
            server_name,
            command: command_str,
            preview_json: Some(formatted),
        });
    }

    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| RegisterError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }

    let backup_path = if config_exists {
        let bak = append_path_suffix(&config_path, ".bak");
        fs::copy(&config_path, &bak).map_err(|source| RegisterError::Io {
            path: bak.display().to_string(),
            source,
        })?;
        Some(bak)
    } else {
        None
    };

    let seq = REGISTER_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = append_path_suffix(
        &config_path,
        &format!(".tmp.{}.{seq}", std::process::id()),
    );
    if let Err(source) = fs::write(&temp_path, formatted.as_bytes()) {
        let _ = fs::remove_file(&temp_path);
        return Err(RegisterError::Io {
            path: temp_path.display().to_string(),
            source,
        });
    }

    // On Windows fs::rename fails when the destination exists; remove it after copying .bak.
    if config_exists {
        if let Err(source) = fs::remove_file(&config_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(RegisterError::Io {
                path: config_display,
                source,
            });
        }
    }

    if let Err(source) = fs::rename(&temp_path, &config_path) {
        let _ = fs::remove_file(&temp_path);
        if let Some(bak) = &backup_path {
            let _ = fs::copy(bak, &config_path);
        }
        return Err(RegisterError::Io {
            path: config_display,
            source,
        });
    }

    Ok(RegisterReport {
        action: if options.unregister {
            RegisterAction::Unregistered
        } else {
            RegisterAction::Registered
        },
        config_path: config_display,
        backup_path: backup_path.map(|p| p.display().to_string()),
        server_name,
        command: command_str,
        preview_json: None,
    })
}

fn resolve_absolute_path(path: &Path) -> Result<PathBuf, RegisterError> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(RegisterError::CurrentDir)?
            .join(path)
    };
    Ok(normalize_lexical_path(&strip_extended_prefix(joined)))
}

fn strip_extended_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{stripped}"));
            }
            if let Some(stripped) = raw.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::Prefix(_) | Component::RootDir) | None
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = REGISTER_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hunter_mcp_reg_test_{tag}_{}_{seq}",
                std::process::id()
            ));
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

    #[test]
    fn register_creates_new_config_without_bom_or_backup() {
        let dir = TempDirGuard::new("new");
        let fake_exe = dir.path().join("hunter-mcp.exe");
        fs::write(&fake_exe, b"stub").unwrap();
        let config_path = dir.path().join("nested").join("mcp_config.json");

        let opts = RegisterOptions::new(&config_path)
            .with_exe_path(&fake_exe)
            .with_game_dir(dir.path().join("game"))
            .with_oodle_dll(dir.path().join("oo2core_9_win64.dll"))
            .with_keyfile(dir.path().join("hunter-keys.json"))
            .with_cache_dir(dir.path().join("cache"));

        let report = register_mcp_config(&opts).expect("register succeeds");
        assert_eq!(report.action(), RegisterAction::Registered);
        assert!(report.backup_path().is_none());

        let bytes = fs::read(&config_path).unwrap();
        assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        let entry = &parsed["mcpServers"]["hunter"];
        assert_eq!(entry["args"], json!(["mcp"]));
        assert_eq!(entry["command"], json!(fake_exe.display().to_string()));
        assert!(entry["env"]["HUNTER_DEFAULT_GAME_DIR"].is_string());
        assert!(entry["env"]["HUNTER_OODLE_DLL"].is_string());
        assert!(entry["env"]["HUNTER_KEYFILE"].is_string());
        assert!(entry["env"]["HUNTER_CACHE_DIR"].is_string());
    }

    #[test]
    fn register_preserves_existing_servers_handles_bom_and_unregisters() {
        let dir = TempDirGuard::new("existing");
        let fake_exe = dir.path().join("hunter-mcp.exe");
        fs::write(&fake_exe, b"stub").unwrap();
        let config_path = dir.path().join("mcp_config.json");

        let initial = "\u{feff}{\"mcpServers\":{\"other\":{\"command\":\"other.exe\"}}}\n";
        fs::write(&config_path, initial.as_bytes()).unwrap();

        let reg = register_mcp_config(
            &RegisterOptions::new(&config_path)
                .with_exe_path(&fake_exe)
                .with_server_name("custom"),
        )
        .expect("update succeeds");
        assert_eq!(reg.action(), RegisterAction::Registered);
        assert!(reg.backup_path().is_some());
        assert!(Path::new(reg.backup_path().unwrap()).is_file());

        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(parsed["mcpServers"]["other"]["command"], "other.exe");
        assert_eq!(
            parsed["mcpServers"]["custom"]["command"],
            fake_exe.display().to_string()
        );
        assert!(parsed["mcpServers"]["custom"].get("env").is_none());

        let unreg = register_mcp_config(
            &RegisterOptions::new(&config_path)
                .with_server_name("custom")
                .with_unregister(true),
        )
        .expect("unregister succeeds");
        assert_eq!(unreg.action(), RegisterAction::Unregistered);
        let after: Value =
            serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
        assert!(after["mcpServers"].get("custom").is_none());
        assert_eq!(after["mcpServers"]["other"]["command"], "other.exe");

        let missing = register_mcp_config(
            &RegisterOptions::new(&config_path)
                .with_server_name("custom")
                .with_unregister(true),
        )
        .expect("second unregister is not_found");
        assert_eq!(missing.action(), RegisterAction::NotFound);
    }

    #[test]
    fn register_dry_run_and_invalid_json_do_not_corrupt_disk() {
        let dir = TempDirGuard::new("dryrun");
        let config_path = dir.path().join("mcp_config.json");

        let preview = register_mcp_config(
            &RegisterOptions::new(&config_path)
                .with_exe_path(dir.path().join("nonexistent.exe"))
                .with_dry_run(true),
        )
        .expect("dry run succeeds");
        assert_eq!(preview.action(), RegisterAction::Preview);
        assert!(preview.preview_json().unwrap().contains("\"mcpServers\""));
        assert!(!config_path.exists());

        fs::write(&config_path, b"{\"mcpServers\": 123}").unwrap();
        let err = register_mcp_config(
            &RegisterOptions::new(&config_path)
                .with_exe_path(dir.path().join("nonexistent.exe"))
                .with_dry_run(true),
        )
        .unwrap_err();
        assert!(matches!(err, RegisterError::InvalidServersField(_)));
        assert_eq!(fs::read(&config_path).unwrap(), b"{\"mcpServers\": 123}");
    }
}
