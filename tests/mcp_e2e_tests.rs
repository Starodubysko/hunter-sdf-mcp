use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};

use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde_json::{json, Value};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test directory");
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

struct McpProcess {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
    stderr_thread: Option<JoinHandle<String>>,
    next_id: u64,
}

impl McpProcess {
    fn spawn(extra_args: &[&str], cache_dir: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hunter-mcp"))
            .arg("mcp")
            .args(extra_args)
            .env_remove("HUNTER_MCP_LOG")
            .env_remove("HUNTER_DEFAULT_GAME_DIR")
            .env("HUNTER_CACHE_DIR", cache_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hunter-mcp mcp");

        let stdin = BufWriter::new(child.stdin.take().expect("take child stdin"));
        let stdout = BufReader::new(child.stdout.take().expect("take child stdout"));
        let mut stderr = child.stderr.take().expect("take child stderr");
        let stderr_thread = thread::spawn(move || {
            let mut buf = String::new();
            let _ = stderr.read_to_string(&mut buf);
            buf
        });

        Self {
            child,
            stdin: Some(stdin),
            stdout,
            stderr_thread: Some(stderr_thread),
            next_id: 1,
        }
    }

    fn send_notification(&mut self, method: &str, params: Option<Value>) {
        let mut msg = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }
        self.write_json(&msg);
    }

    fn request(&mut self, method: &str, params: Option<Value>) -> Value {
        let id = self.next_id;
        self.next_id += 1;

        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }
        self.write_json(&msg);

        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read MCP stdout line");
        assert!(n > 0, "MCP server closed stdout unexpectedly while awaiting id={id}");

        let resp: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid JSON-RPC response for id={id}: {e}\nline={line}"));
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id, "out-of-order or unexpected response: {resp}");
        resp
    }

    fn call_tool_ok(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.request(
            "tools/call",
            Some(json!({
                "name": name,
                "arguments": arguments,
            })),
        );
        assert!(resp.get("error").is_none(), "JSON-RPC error calling {name}: {resp}");

        let result = &resp["result"];
        assert_eq!(result["isError"], false, "tool {name} returned isError=true: {result}");

        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("tool {name} missing text content: {result}"));
        let parsed_text: Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("tool {name} text content is not valid JSON: {e}"));
        let structured = result["structuredContent"].clone();
        assert_eq!(
            parsed_text, structured,
            "tool {name} text content must match structuredContent"
        );
        structured
    }

    fn call_tool_err(&mut self, name: &str, arguments: Value) -> String {
        let resp = self.request(
            "tools/call",
            Some(json!({
                "name": name,
                "arguments": arguments,
            })),
        );
        assert!(
            resp.get("error").is_none(),
            "expected tool-level error, got JSON-RPC error: {resp}"
        );

        let result = &resp["result"];
        assert_eq!(result["isError"], true, "expected isError=true for {name}: {result}");
        let msg = result["content"][0]["text"]
            .as_str()
            .expect("error content text")
            .to_string();
        assert!(!msg.trim().is_empty(), "tool error text must not be empty");
        msg
    }

    fn write_json(&mut self, value: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        let line = serde_json::to_string(value).expect("serialize JSON-RPC message");
        writeln!(stdin, "{line}").expect("write JSON-RPC line");
        stdin.flush().expect("flush JSON-RPC stdin");
    }

    fn shutdown(mut self) -> String {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait for hunter-mcp exit");
        let stderr = self
            .stderr_thread
            .take()
            .map(|h| h.join().expect("join stderr reader"))
            .unwrap_or_default();
        assert!(status.success(), "hunter-mcp exited with {status}; stderr={stderr}");
        stderr
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn build_synthetic_stf2_rgba8(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![0u8; 0x4C];
    out[..4].copy_from_slice(b"STF\x02");
    let q: u64 = 0x0E
        | (1u64 << 8)
        | ((width as u64 & 0x7FFF) << 10)
        | ((height as u64 & 0x7FFF) << 25)
        | (1u64 << 40)
        | (1u64 << 56);
    out[4..12].copy_from_slice(&q.to_le_bytes());
    for y in 0..height {
        for x in 0..width {
            out.extend_from_slice(&[(x as u8).max(1), (y as u8).max(1), 200, 255]);
        }
    }
    out
}

fn build_synthetic_bv2_material() -> Vec<u8> {
    let strings = ["shaderFile", "snowdrop/shaders/demo.mshader", "AlphaTest"];
    let ints = [0i32, 2, 2, (2 << 3) | 2, (1 << 3) | 2, (2 << 2) | 3];

    let mut out = Vec::new();
    out.extend_from_slice(b"\xffBV2");
    out.push(4 << 2); // version 4
    out.push((strings.len() as u8) << 2);
    out.push(1 << 2); // node_count
    out.push(0); // reserved_a
    out.push((ints.len() as u8) << 2);
    out.push(0); // reserved_b

    for s in &strings {
        out.push((s.len() as u8) << 3);
    }
    for s in &strings {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    for &val in &ints {
        out.push(3);
        out.extend_from_slice(&val.to_le_bytes());
    }
    out.push(0); // root table node tag 0
    out
}

fn write_synthetic_toc(dir: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
    fs::create_dir_all(dir).expect("create synthetic module dir");
    let mut sdfdata = Vec::new();
    let mut trie = Vec::new();

    for (idx, &(path, payload)) in entries.iter().enumerate() {
        let is_last = idx + 1 == entries.len();
        let patch_pos = if !is_last {
            trie.push(0x80);
            let pos = trie.len();
            trie.extend_from_slice(&0u32.to_le_bytes());
            Some(pos)
        } else {
            None
        };

        for seg in path.as_bytes().chunks(0x1F) {
            trie.push(seg.len() as u8);
            trie.extend_from_slice(seg);
        }

        trie.push(0x42); // 1 chunk
        trie.extend_from_slice(&0u32.to_le_bytes());

        let offset = sdfdata.len() as u32;
        let uncomp_size = payload.len() as u32;
        sdfdata.extend_from_slice(payload);

        trie.push(0x03 | 0x10);
        trie.extend_from_slice(&uncomp_size.to_le_bytes());
        trie.extend_from_slice(&offset.to_le_bytes());
        trie.extend_from_slice(&0u32.to_le_bytes());

        if let Some(pos) = patch_pos {
            let right_off = trie.len() as u32;
            trie[pos..pos + 4].copy_from_slice(&right_off.to_le_bytes());
        }
    }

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
    fs::write(&toc_path, &toc).expect("write sdf.sdftoc");
    fs::write(dir.join("sdf-A-0000.sdfdata"), &sdfdata).expect("write sdfdata");
    toc_path
}

fn verify_handshake_and_tools(client: &mut McpProcess) {
    let init = client.request(
        "initialize",
        Some(json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "hunter-e2e-test", "version": "0.1.0" }
        })),
    );
    assert!(init.get("error").is_none(), "initialize failed: {init}");
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "hunter-mcp");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    // Notification must produce no stdout line; the immediate ping verifies silence.
    client.send_notification("notifications/initialized", None);
    let ping = client.request("ping", None);
    assert!(ping.get("error").is_none(), "ping failed: {ping}");
    assert_eq!(ping["result"], json!({}));

    let tools_resp = client.request("tools/list", None);
    assert!(tools_resp.get("error").is_none(), "tools/list failed: {tools_resp}");
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 7, "expected 7 MCP tools");

    let expected: BTreeSet<&str> = [
        "hunter_discover_tocs",
        "hunter_toc_stats",
        "hunter_search",
        "hunter_inspect",
        "hunter_extract_raw",
        "hunter_export_texture",
        "hunter_export_model",
    ]
    .into_iter()
    .collect();

    let mut actual = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let desc = tool["description"].as_str().expect("tool description");
        assert!(!desc.trim().is_empty(), "empty description for {name}");

        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], "object", "inputSchema.type for {name}");
        let props = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("missing properties for {name}"));
        let required = schema["required"]
            .as_array()
            .unwrap_or_else(|| panic!("missing required array for {name}"));
        for req in required {
            let key = req.as_str().expect("required key string");
            assert!(
                props.contains_key(key),
                "required key {key} missing from properties of {name}"
            );
        }
        actual.insert(name);
    }
    assert_eq!(actual, expected);
}

fn find_exported_path(files: &[Value], format: &str) -> PathBuf {
    let entry = files
        .iter()
        .find(|f| f["format"].as_str() == Some(format))
        .unwrap_or_else(|| panic!("missing exported format {format} in {files:?}"));
    assert!(entry["bytes"].as_u64().unwrap_or(0) > 0, "zero-byte export for {format}");
    PathBuf::from(entry["path"].as_str().expect("exported file path"))
}

#[test]
fn stdio_mcp_synthetic_e2e_session() {
    let temp_dir = TempDirGuard::new("hunter_mcp_synth_e2e");
    let game_dir = temp_dir.path().join("game");
    let cache_dir = temp_dir.path().join("cache");
    let out_dir = temp_dir.path().join("out");

    let tex_bytes = build_synthetic_stf2_rgba8(8, 8);
    let mat_bytes = build_synthetic_bv2_material();
    let txt_bytes = b"setting = enabled\ncount = 3\n";

    let tex_vpath = "art/textures/sample_albedo.dds";
    let mat_vpath = "art/materials/sample.mmaterial";
    let txt_vpath = "config/settings.txt";
    let evil_vpath = "../../outside_escape.txt";

    let mod_a_toc = write_synthetic_toc(
        &game_dir.join("base").join("sdf").join("pc").join("data"),
        &[
            (tex_vpath, &tex_bytes),
            (mat_vpath, &mat_bytes),
            (txt_vpath, txt_bytes),
            (evil_vpath, b"do_not_escape"),
        ],
    );
    let _mod_b_toc = write_synthetic_toc(
        &game_dir.join("dlc1").join("sdf").join("pc").join("data"),
        &[("dlc1/notes.txt", b"dlc note")],
    );

    let mut client = McpProcess::spawn(&[], &cache_dir);
    verify_handshake_and_tools(&mut client);

    // Without HUNTER_DEFAULT_GAME_DIR or game_dir, discovery returns an error.
    let missing_dir_err = client.call_tool_err("hunter_discover_tocs", json!({}));
    assert!(
        missing_dir_err.contains("HUNTER_DEFAULT_GAME_DIR"),
        "expected env hint in error: {missing_dir_err}"
    );

    let discover = client.call_tool_ok(
        "hunter_discover_tocs",
        json!({ "game_dir": game_dir.to_string_lossy() }),
    );
    assert_eq!(discover["total_tocs"], 2);

    let stats = client.call_tool_ok(
        "hunter_toc_stats",
        json!({ "toc_path": mod_a_toc.to_string_lossy() }),
    );
    assert_eq!(stats["version"], 23);
    assert_eq!(stats["entry_count"], 4);

    let search = client.call_tool_ok(
        "hunter_search",
        json!({
            "toc_path": mod_a_toc.to_string_lossy(),
            "pattern": "sample",
            "mode": "substring",
            "limit": 10
        }),
    );
    assert_eq!(search["total_matches"], 2);
    assert_eq!(search["returned"], 2);

    let tex_info = client.call_tool_ok(
        "hunter_inspect",
        json!({ "toc_path": mod_a_toc.to_string_lossy(), "entry": tex_vpath }),
    );
    assert_eq!(tex_info["details"]["detected_type"], "texture");
    assert_eq!(tex_info["details"]["container_kind"], "stf2");
    assert_eq!(tex_info["details"]["width"], 8);
    assert_eq!(tex_info["details"]["height"], 8);

    let mat_info = client.call_tool_ok(
        "hunter_inspect",
        json!({ "toc_path": mod_a_toc.to_string_lossy(), "entry": mat_vpath }),
    );
    assert_eq!(mat_info["details"]["detected_type"], "material");
    assert_eq!(mat_info["details"]["format"], "bv2");
    assert_eq!(mat_info["details"]["shader_file"], "snowdrop/shaders/demo.mshader");
    assert_eq!(mat_info["details"]["properties"]["AlphaTest"], true);

    let raw_out = out_dir.join("raw").join("sample.mmaterial");
    let raw_report = client.call_tool_ok(
        "hunter_extract_raw",
        json!({
            "toc_path": mod_a_toc.to_string_lossy(),
            "entry": mat_vpath,
            "out_path": raw_out.to_string_lossy(),
            "preserve_path": false
        }),
    );
    assert_eq!(raw_report["bytes_written"], mat_bytes.len());
    assert_eq!(fs::read(&raw_out).expect("read extracted raw"), mat_bytes);

    let tree_dir = out_dir.join("tree");
    let _tree_report = client.call_tool_ok(
        "hunter_extract_raw",
        json!({
            "toc_path": mod_a_toc.to_string_lossy(),
            "entry": txt_vpath,
            "out_path": tree_dir.to_string_lossy(),
            "preserve_path": true
        }),
    );
    assert_eq!(
        fs::read(tree_dir.join("config").join("settings.txt")).expect("read preserved path"),
        txt_bytes
    );

    // Path traversal entry must be rejected in preserve_path mode without writing outside out_dir.
    let traversal_err = client.call_tool_err(
        "hunter_extract_raw",
        json!({
            "toc_path": mod_a_toc.to_string_lossy(),
            "entry": evil_vpath,
            "out_path": tree_dir.to_string_lossy(),
            "preserve_path": true
        }),
    );
    assert!(
        traversal_err.to_ascii_lowercase().contains("unsafe"),
        "expected unsafe-path rejection, got: {traversal_err}"
    );
    assert!(!temp_dir.path().join("outside_escape.txt").exists());

    let tex_dir = out_dir.join("textures");
    let tex_report = client.call_tool_ok(
        "hunter_export_texture",
        json!({
            "toc_path": mod_a_toc.to_string_lossy(),
            "entry": tex_vpath,
            "out_dir": tex_dir.to_string_lossy(),
            "format": "both",
            "preserve_path": true
        }),
    );
    let tex_files = tex_report["files_written"].as_array().expect("tex files_written");
    assert_eq!(tex_files.len(), 2);

    let dds_path = find_exported_path(tex_files, "dds");
    assert!(dds_path.starts_with(&tex_dir));
    let dds_bytes = fs::read(&dds_path).expect("read exported DDS");
    assert_eq!(&dds_bytes[..4], b"DDS ");

    let png_path = find_exported_path(tex_files, "png");
    let png_bytes = fs::read(&png_path).expect("read exported PNG");
    let decoder = png::Decoder::new(Cursor::new(&png_bytes));
    let reader = decoder.read_info().expect("decode exported PNG header");
    assert_eq!(reader.info().width, 8);
    assert_eq!(reader.info().height, 8);

    let err_msg = client.call_tool_err(
        "hunter_inspect",
        json!({
            "toc_path": mod_a_toc.to_string_lossy(),
            "entry": "missing/asset.dds"
        }),
    );
    assert!(
        err_msg.to_ascii_lowercase().contains("not found")
            || err_msg.to_ascii_lowercase().contains("missing"),
        "unexpected missing-entry error: {err_msg}"
    );

    let ping = client.request("ping", None);
    assert!(ping.get("error").is_none());
    assert_eq!(ping["result"], json!({}));

    let stderr = client.shutdown();
    assert!(stderr.is_empty(), "expected clean stderr, got: {stderr}");
}

#[test]
#[ignore = "requires HUNTER_TEST_GAME_DIR or HUNTER_DEFAULT_GAME_DIR pointing to local Snowdrop archives"]
fn stdio_mcp_live_game_smoke() {
    let game_dir = std::env::var("HUNTER_TEST_GAME_DIR")
        .or_else(|_| std::env::var("HUNTER_DEFAULT_GAME_DIR"))
        .expect("set HUNTER_TEST_GAME_DIR or HUNTER_DEFAULT_GAME_DIR to run live-game tests");
    let temp_dir = TempDirGuard::new("hunter_mcp_live_e2e");
    let mut client = McpProcess::spawn(&[], temp_dir.path());
    verify_handshake_and_tools(&mut client);

    let discover = client.call_tool_ok(
        "hunter_discover_tocs",
        json!({ "game_dir": game_dir }),
    );
    let tocs = discover["tocs"].as_array().expect("tocs array");
    assert!(!tocs.is_empty());
    let first_toc = tocs[0]["path"].as_str().expect("first toc path");

    let stats = client.call_tool_ok("hunter_toc_stats", json!({ "toc_path": first_toc }));
    assert!(stats["entry_count"].as_u64().unwrap_or(0) > 0);

    let stderr = client.shutdown();
    assert!(stderr.is_empty(), "expected clean stderr, got: {stderr}");
}

impl McpProcess {
    fn send_raw_bytes(&mut self, bytes: &[u8]) -> Value {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(bytes).expect("write raw MCP bytes");
        stdin.flush().expect("flush raw MCP bytes");
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read MCP stdout line");
        assert!(n > 0, "MCP server closed stdout unexpectedly");
        serde_json::from_str(line.trim()).expect("valid JSON-RPC response")
    }
}

#[test]
fn stdio_mcp_protocol_validation_batching_and_invalid_utf8() {
    let cache_dir = TempDirGuard::new("hunter_mcp_proto_cache");
    let mut client = McpProcess::spawn(&[], cache_dir.path());

    // Request validation (Issue 16).
    let bool_id = client.send_raw_bytes(b"{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}\n");
    assert_eq!(bool_id["error"]["code"], -32600);
    assert_eq!(bool_id["id"], Value::Null);

    let empty_obj = client.send_raw_bytes(b"{}\n");
    assert_eq!(empty_obj["error"]["code"], -32600);
    assert_eq!(empty_obj["id"], Value::Null);

    let bad_init = client.request("initialize", None);
    assert_eq!(bad_init["error"]["code"], -32602);

    let bad_ping = client.request("ping", Some(json!(true)));
    assert_eq!(bad_ping["error"]["code"], -32602);

    // Invalid UTF-8 line returns -32700 and server stays alive for subsequent ping.
    let bad_utf8 = client.send_raw_bytes(b"\xff\xfe\n");
    assert_eq!(bad_utf8["error"]["code"], -32700);
    let after_utf8 = client.request("ping", None);
    assert_eq!(after_utf8["result"], json!({}));

    // Batching on 2025-03-26 (Issue 15).
    let init_2025_03 = client.request(
        "initialize",
        Some(json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "proto-test", "version": "1.0" }
        })),
    );
    assert_eq!(init_2025_03["result"]["protocolVersion"], "2025-03-26");

    let batch = client.send_raw_bytes(
        b"[{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"id\":102,\"method\":\"ping\"}]\n",
    );
    let arr = batch.as_array().expect("batch response array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], 101);
    assert_eq!(arr[1]["id"], 102);

    let empty_batch = client.send_raw_bytes(b"[]\n");
    assert_eq!(empty_batch["error"]["code"], -32600);

    // Tool schema validation (Issue 17).
    let num_entry = client.request(
        "tools/call",
        Some(json!({
            "name": "hunter_inspect",
            "arguments": { "toc_path": "x.sdftoc", "entry": 42 }
        })),
    );
    assert_eq!(num_entry["error"]["code"], -32602);

    let null_limit = client.request(
        "tools/call",
        Some(json!({
            "name": "hunter_search",
            "arguments": { "limit": null }
        })),
    );
    assert_eq!(null_limit["error"]["code"], -32602);

    let alias_mode = client.request(
        "tools/call",
        Some(json!({
            "name": "hunter_search",
            "arguments": { "mode": "sub" }
        })),
    );
    assert_eq!(alias_mode["error"]["code"], -32602);

    let alias_tex_fmt = client.request(
        "tools/call",
        Some(json!({
            "name": "hunter_export_texture",
            "arguments": { "toc_path": "x.sdftoc", "entry": "a.dds", "out_dir": "out", "format": "all" }
        })),
    );
    assert_eq!(alias_tex_fmt["error"]["code"], -32602);

    let array_args = client.request(
        "tools/call",
        Some(json!({
            "name": "hunter_discover_tocs",
            "arguments": []
        })),
    );
    assert_eq!(array_args["error"]["code"], -32602);

    // Batching rejected after negotiating 2025-06-18.
    let init_2025_06 = client.request(
        "initialize",
        Some(json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "proto-test", "version": "1.0" }
        })),
    );
    assert_eq!(init_2025_06["result"]["protocolVersion"], "2025-06-18");
    let rejected_batch = client.send_raw_bytes(
        b"[{\"jsonrpc\":\"2.0\",\"id\":201,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"id\":202,\"method\":\"ping\"}]\n",
    );
    assert_eq!(rejected_batch["error"]["code"], -32600);

    let stderr = client.shutdown();
    assert!(
        stderr.contains("invalid UTF-8 line"),
        "expected invalid UTF-8 diagnostic on stderr, got: {stderr}"
    );
}
