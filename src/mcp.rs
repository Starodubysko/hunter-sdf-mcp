//! JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.
//!
//! Reads newline-delimited JSON-RPC messages from stdin, writes responses to stdout and logs diagnostics to stderr.

use std::fs;
use std::io::{self, BufRead, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use serde::Serialize;
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::sdf::index::atomic_replace_file;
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
const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_SIZE: usize = 1024;

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

enum LineRead {
    Eof,
    Line,
    TooLong,
}

enum ToolCallError {
    InvalidParams(String),
    Execution(String),
}

impl From<String> for ToolCallError {
    fn from(msg: String) -> Self {
        Self::Execution(msg)
    }
}

/// Stdio JSON-RPC 2.0 MCP server backed by a cached `HunterService`.
pub struct McpServer {
    service: HunterService,
    verbose: bool,
    negotiated_protocol: RwLock<Option<&'static str>>,
}

impl McpServer {
    /// Creates an MCP server wrapping the provided `HunterService`.
    pub fn new(service: HunterService) -> Self {
        let verbose = std::env::var("HUNTER_MCP_LOG")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
        Self {
            service,
            verbose,
            negotiated_protocol: RwLock::new(None),
        }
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
        let mut line_buf = Vec::new();
        loop {
            match read_bounded_line(&mut reader, &mut line_buf, MAX_MCP_LINE_BYTES)? {
                LineRead::Eof => break,
                LineRead::TooLong => {
                    let resp = error_response(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        format!("Invalid Request: line exceeds {MAX_MCP_LINE_BYTES} bytes"),
                    );
                    writer.write_all(resp.as_bytes())?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
                LineRead::Line => {
                    let trimmed = trim_ascii_whitespace(&line_buf);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let line = match std::str::from_utf8(trimmed) {
                        Ok(s) => s,
                        Err(err) => {
                            self.log_err(&format!("invalid UTF-8 line: {err}"));
                            let resp = error_response(
                                Value::Null,
                                ERR_PARSE,
                                format!("Parse error: invalid UTF-8: {err}"),
                            );
                            writer.write_all(resp.as_bytes())?;
                            writer.write_all(b"\n")?;
                            writer.flush()?;
                            continue;
                        }
                    };
                    if let Some(response) = self.handle_line(line) {
                        writer.write_all(response.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                    }
                }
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

    /// Processes a parsed JSON-RPC message (or batch array) and returns an optional response `Value`.
    pub fn handle_value(&self, msg: &Value) -> Option<Value> {
        if let Value::Array(items) = msg {
            let negotiated = self
                .negotiated_protocol
                .read()
                .ok()
                .and_then(|g| *g);
            if negotiated == Some("2025-06-18") {
                return Some(error_value(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: JSON-RPC batching is not supported in protocol version 2025-06-18",
                ));
            }
            if items.is_empty() {
                return Some(error_value(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: empty batch",
                ));
            }
            if items.len() > MAX_BATCH_SIZE {
                return Some(error_value(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: batch size limit exceeded",
                ));
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = self.handle_single_value(item) {
                    responses.push(resp);
                }
            }
            return if responses.is_empty() {
                None
            } else {
                Some(Value::Array(responses))
            };
        }
        self.handle_single_value(msg)
    }

    fn handle_single_value(&self, msg: &Value) -> Option<Value> {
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

        let req_id = if let Some(id_val) = obj.get("id") {
            if !is_valid_request_id(id_val) {
                return Some(error_value(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: id must be a string or integer",
                ));
            }
            Some(id_val.clone())
        } else {
            None
        };

        let version = obj.get("jsonrpc").and_then(Value::as_str);
        if version != Some(JSONRPC_VERSION) {
            return Some(error_value(
                req_id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request: jsonrpc must be \"2.0\"",
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(error_value(
                req_id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request: missing string method",
            ));
        };

        let params = obj.get("params");

        let Some(req_id) = req_id else {
            self.handle_notification(method);
            return None;
        };

        match method {
            "initialize" => Some(self.handle_initialize(req_id, params)),
            "ping" => match params {
                None | Some(Value::Object(_)) => Some(ok_value(req_id, json!({}))),
                Some(_) => Some(error_value(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: ping expects an object or omitted params",
                )),
            },
            "tools/list" => match params {
                None => Some(ok_value(req_id, json!({ "tools": tool_definitions() }))),
                Some(Value::Object(map)) => {
                    if let Some(cursor) = map.get("cursor") {
                        if !cursor.is_string() {
                            return Some(error_value(
                                req_id,
                                ERR_INVALID_PARAMS,
                                "Invalid params: \"cursor\" must be a string",
                            ));
                        }
                    }
                    Some(ok_value(req_id, json!({ "tools": tool_definitions() })))
                }
                Some(_) => Some(error_value(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: tools/list expects an object or omitted params",
                )),
            },
            "tools/call" => Some(self.handle_tools_call(req_id, params)),
            _ => Some(error_value(
                req_id,
                ERR_METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }

    fn handle_initialize(&self, req_id: Value, params: Option<&Value>) -> Value {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: initialize requires an object with protocolVersion, capabilities and clientInfo",
            );
        };

        let Some(requested) = params_obj
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing non-empty string \"protocolVersion\"",
            );
        };

        if !params_obj.get("capabilities").is_some_and(Value::is_object) {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing object field \"capabilities\"",
            );
        }

        let Some(client_info) = params_obj.get("clientInfo").and_then(Value::as_object) else {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing object field \"clientInfo\"",
            );
        };
        if !client_info
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
            || !client_info.get("version").is_some_and(Value::is_string)
        {
            return error_value(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: \"clientInfo\" requires non-empty string \"name\" and string \"version\"",
            );
        }

        let negotiated = SUPPORTED_PROTOCOL_VERSIONS
            .iter()
            .copied()
            .find(|&ver| ver == requested)
            .unwrap_or(DEFAULT_PROTOCOL_VERSION);

        if let Ok(mut guard) = self.negotiated_protocol.write() {
            *guard = Some(negotiated);
        }

        ok_value(
            req_id,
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
            }),
        )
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
            None => &empty_map,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return error_value(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: \"arguments\" must be a JSON object",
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
            Err(ToolCallError::InvalidParams(message)) => {
                error_value(req_id, ERR_INVALID_PARAMS, message)
            }
            Err(ToolCallError::Execution(message)) => {
                if self.verbose {
                    self.log_err(&format!("tool error ({name}): {message}"));
                }
                ok_value(req_id, tool_error(message))
            }
        }
    }

    fn call_discover_tocs(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(args, &["game_dir"])?;
        let game_dir = optional_string(args, "game_dir")?;
        let report = self
            .service
            .discover_tocs(game_dir.as_deref().map(Path::new))
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn call_toc_stats(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(args, &["toc_path"])?;
        let toc_path = required_string(args, "toc_path")?;
        let report = self
            .service
            .toc_stats(Path::new(&toc_path))
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn call_search(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(
            args,
            &[
                "toc_path",
                "game_dir",
                "pattern",
                "mode",
                "extension",
                "kind",
                "offset",
                "limit",
            ],
        )?;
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
            let mode = parse_search_mode_strict(&mode_str)?;
            opts = opts.with_mode(mode);
        }
        if let Some(ext) = optional_string(args, "extension")? {
            opts = opts.with_extension(ext);
        }
        if let Some(kind_str) = optional_string(args, "kind")? {
            let kind = parse_asset_kind_strict(&kind_str)?;
            opts = opts.with_kind(kind);
        }
        if let Some(offset) = optional_usize(args, "offset")? {
            opts = opts.with_offset(offset);
        }
        if let Some(limit) = optional_usize(args, "limit")? {
            if limit == 0 {
                return Err(ToolCallError::InvalidParams(
                    "argument \"limit\" must be >= 1".to_string(),
                ));
            }
            opts = opts.with_limit(limit);
        }

        let report = self
            .service
            .search(&opts)
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn call_inspect(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(args, &["toc_path", "entry"])?;
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let report = self
            .service
            .inspect(Path::new(&toc_path), &target)
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn call_extract_raw(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(args, &["toc_path", "entry", "out_path", "preserve_path"])?;
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let out_path = required_string(args, "out_path")?;
        let preserve_path = optional_bool(args, "preserve_path")?;

        let report = self
            .service
            .extract_raw(
                Path::new(&toc_path),
                &target,
                Path::new(&out_path),
                preserve_path,
            )
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn call_export_texture(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(
            args,
            &["toc_path", "entry", "out_dir", "format", "preserve_path"],
        )?;
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let out_dir = required_string(args, "out_dir")?;
        let format = match optional_string(args, "format")? {
            Some(s) => parse_texture_format_strict(&s)?,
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
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn call_export_model(&self, args: &Map<String, Value>) -> Result<Value, ToolCallError> {
        reject_unknown_keys(
            args,
            &["toc_path", "entry", "out_dir", "format", "preserve_path"],
        )?;
        let toc_path = required_string(args, "toc_path")?;
        let target = required_entry_selector(args)?;
        let out_dir = required_string(args, "out_dir")?;
        let format = match optional_string(args, "format")? {
            Some(s) => parse_model_format_strict(&s)?,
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
            .map_err(|e| ToolCallError::Execution(e.to_string()))?;
        Ok(to_json_value(&report)?)
    }

    fn log_err(&self, msg: &str) {
        let _ = writeln!(io::stderr(), "[hunter-mcp] {msg}");
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    buf.clear();
    let mut too_long = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            return if too_long {
                Ok(LineRead::TooLong)
            } else if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line)
            };
        }

        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            if !too_long {
                let take = &available[..nl];
                if buf.len().saturating_add(take.len()) > max_bytes {
                    too_long = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(take);
                }
            }
            reader.consume(nl + 1);
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }

        let len = available.len();
        if !too_long {
            if buf.len().saturating_add(len) > max_bytes {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn is_valid_request_id(val: &Value) -> bool {
    match val {
        Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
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

fn reject_unknown_keys(
    args: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ToolCallError> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ToolCallError::InvalidParams(format!(
                "unknown argument \"{key}\""
            )));
        }
    }
    Ok(())
}

fn required_string(args: &Map<String, Value>, key: &str) -> Result<String, ToolCallError> {
    let Some(val) = args.get(key) else {
        return Err(ToolCallError::InvalidParams(format!(
            "missing required argument \"{key}\""
        )));
    };
    let Some(s) = val.as_str() else {
        return Err(ToolCallError::InvalidParams(format!(
            "argument \"{key}\" must be a string"
        )));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ToolCallError::InvalidParams(format!(
            "argument \"{key}\" must not be empty"
        )));
    }
    Ok(trimmed.to_string())
}

fn optional_string(args: &Map<String, Value>, key: &str) -> Result<Option<String>, ToolCallError> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(_) => Err(ToolCallError::InvalidParams(format!(
            "argument \"{key}\" must be a string"
        ))),
    }
}

fn optional_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, ToolCallError> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ToolCallError::InvalidParams(format!(
            "argument \"{key}\" must be a boolean"
        ))),
    }
}

fn optional_usize(args: &Map<String, Value>, key: &str) -> Result<Option<usize>, ToolCallError> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::Number(n)) => {
            let Some(v) = n.as_u64() else {
                return Err(ToolCallError::InvalidParams(format!(
                    "argument \"{key}\" must be a non-negative integer"
                )));
            };
            usize::try_from(v)
                .map(Some)
                .map_err(|_| ToolCallError::InvalidParams(format!("argument \"{key}\" is out of range")))
        }
        Some(_) => Err(ToolCallError::InvalidParams(format!(
            "argument \"{key}\" must be a non-negative integer"
        ))),
    }
}

fn required_entry_selector(args: &Map<String, Value>) -> Result<EntrySelector, ToolCallError> {
    let raw = required_string(args, "entry")?;
    Ok(EntrySelector::parse(&raw))
}

fn parse_search_mode_strict(raw: &str) -> Result<SearchMode, ToolCallError> {
    match raw {
        "substring" => Ok(SearchMode::Substring),
        "glob" => Ok(SearchMode::Glob),
        "regex" => Ok(SearchMode::Regex),
        other => Err(ToolCallError::InvalidParams(format!(
            "invalid mode \"{other}\" (expected substring, glob or regex)"
        ))),
    }
}

fn parse_asset_kind_strict(raw: &str) -> Result<AssetKind, ToolCallError> {
    match raw {
        "texture" => Ok(AssetKind::Texture),
        "model" => Ok(AssetKind::Model),
        "material" => Ok(AssetKind::Material),
        "skeleton" => Ok(AssetKind::Skeleton),
        "animation" => Ok(AssetKind::Animation),
        "shader" => Ok(AssetKind::Shader),
        "audio" => Ok(AssetKind::Audio),
        "localization" => Ok(AssetKind::Localization),
        "binary_data" => Ok(AssetKind::BinaryData),
        "other" => Ok(AssetKind::Other),
        other => Err(ToolCallError::InvalidParams(format!(
            "invalid kind \"{other}\""
        ))),
    }
}

fn parse_texture_format_strict(raw: &str) -> Result<TextureExportFormat, ToolCallError> {
    match raw {
        "dds" => Ok(TextureExportFormat::Dds),
        "png" => Ok(TextureExportFormat::Png),
        "both" => Ok(TextureExportFormat::Both),
        other => Err(ToolCallError::InvalidParams(format!(
            "invalid texture format \"{other}\" (expected dds, png or both)"
        ))),
    }
}

fn parse_model_format_strict(raw: &str) -> Result<ModelExportFormat, ToolCallError> {
    match raw {
        "obj" => Ok(ModelExportFormat::Obj),
        "gltf" => Ok(ModelExportFormat::Gltf),
        "skeleton" => Ok(ModelExportFormat::Skeleton),
        "all" => Ok(ModelExportFormat::All),
        other => Err(ToolCallError::InvalidParams(format!(
            "invalid model format \"{other}\" (expected obj, gltf, skeleton or all)"
        ))),
    }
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
                "required": [],
                "additionalProperties": false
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
                "required": ["toc_path"],
                "additionalProperties": false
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
                "required": [],
                "additionalProperties": false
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
                "required": ["toc_path", "entry"],
                "additionalProperties": false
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
                "required": ["toc_path", "entry", "out_path"],
                "additionalProperties": false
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
                "required": ["toc_path", "entry", "out_dir"],
                "additionalProperties": false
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
                "required": ["toc_path", "entry", "out_dir"],
                "additionalProperties": false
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
    let write_res = (|| -> io::Result<()> {
        let mut file = fs::File::create(&temp_path)?;
        file.write_all(formatted.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(RegisterError::Io {
            path: temp_path.display().to_string(),
            source,
        });
    }

    if let Err(source) = atomic_replace_file(&temp_path, &config_path) {
        let _ = fs::remove_file(&temp_path);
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

    #[test]
    fn atomic_replace_preserves_target_when_source_is_missing() {
        let dir = TempDirGuard::new("atomic");
        let target = dir.path().join("mcp_config.json");
        let missing_src = dir.path().join("does_not_exist.tmp");
        let original = b"{\"mcpServers\":{\"keep\":{}}}\n";
        fs::write(&target, original).unwrap();

        let err = atomic_replace_file(&missing_src, &target).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&target).unwrap(), original);
    }

    #[test]
    fn bounded_line_reader_resyncs_after_oversized_line() {
        let mut input = Vec::new();
        input.extend(std::iter::repeat_n(b'x', 128));
        input.push(b'\n');
        input.extend_from_slice(b"{\"ok\":true}\n");
        let mut reader = io::Cursor::new(input);
        let mut buf = Vec::new();

        assert!(matches!(
            read_bounded_line(&mut reader, &mut buf, 32).unwrap(),
            LineRead::TooLong
        ));
        assert!(matches!(
            read_bounded_line(&mut reader, &mut buf, 32).unwrap(),
            LineRead::Line
        ));
        assert_eq!(buf, b"{\"ok\":true}");
    }
}
