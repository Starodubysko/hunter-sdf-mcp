//! CLI entrypoint (`hunter-mcp`) for inspecting, searching, extracting and exporting Snowdrop archives or running the stdio MCP server.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use hunter_mcp::mcp::{
    register_mcp_config, McpServer, RegisterAction, RegisterOptions, RegisterReport,
};
use hunter_mcp::sdf::AssetKind;
use hunter_mcp::service::{
    DiscoverTocsReport, EntrySelector, ExportModelReport, ExportTextureReport, ExtractRawReport,
    HunterService, InspectDetails, InspectReport, ModelExportFormat, SearchMode, SearchOptions,
    SearchReport, ServiceConfig, TextureExportFormat, TocStatsReport,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
struct GlobalFlags {
    json: bool,
    game_dir: Option<PathBuf>,
    oodle_dll: Option<PathBuf>,
    keyfile: Option<PathBuf>,
    disk_cache: bool,
    verbose: bool,
}

impl Default for GlobalFlags {
    fn default() -> Self {
        Self {
            json: false,
            game_dir: None,
            oodle_dll: None,
            keyfile: None,
            disk_cache: true,
            verbose: false,
        }
    }
}

enum Command {
    Help(Option<String>),
    Version,
    Discover {
        game_dir: Option<PathBuf>,
    },
    Stats {
        toc_path: PathBuf,
    },
    Search {
        toc_path: Option<PathBuf>,
        game_dir: Option<PathBuf>,
        pattern: Option<String>,
        mode: SearchMode,
        extension: Option<String>,
        kind: Option<AssetKind>,
        offset: usize,
        limit: usize,
    },
    Inspect {
        toc_path: PathBuf,
        entry: EntrySelector,
    },
    Extract {
        toc_path: PathBuf,
        entry: EntrySelector,
        out_path: PathBuf,
        preserve_path: Option<bool>,
    },
    ExportTexture {
        toc_path: PathBuf,
        entry: EntrySelector,
        out_dir: PathBuf,
        format: TextureExportFormat,
        preserve_path: bool,
    },
    ExportModel {
        toc_path: PathBuf,
        entry: EntrySelector,
        out_dir: PathBuf,
        format: ModelExportFormat,
        preserve_path: bool,
    },
    Mcp,
    Register(RegisterOptions),
}

enum CliError {
    Usage(String),
    Runtime(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(msg)) => {
            eprintln!("error: {msg}");
            eprintln!("Run `hunter-mcp --help` for usage.");
            ExitCode::from(2)
        }
        Err(CliError::Runtime(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<(), CliError> {
    let (global, cmd) = parse_cli(args)?;

    match cmd {
        Command::Help(sub) => {
            print_help(sub.as_deref());
            return Ok(());
        }
        Command::Version => {
            println!("hunter-mcp {VERSION}");
            return Ok(());
        }
        Command::Register(opts) => {
            let report =
                register_mcp_config(&opts).map_err(|e| CliError::Runtime(e.to_string()))?;
            return emit_output(global.json, &report, print_register_human);
        }
        _ => {}
    }

    let mut config = ServiceConfig::from_env().with_disk_cache(global.disk_cache);
    if !global.disk_cache {
        config = config.with_memory_cache_capacity(0);
    }
    if let Some(dir) = global.game_dir {
        config = config.with_default_game_dir(dir);
    }
    if let Some(dll) = global.oodle_dll {
        config = config.with_oodle_dll(dll);
    }
    if let Some(keyfile) = global.keyfile {
        config = config.with_keyfile_path(keyfile);
    }
    let service = HunterService::with_config(config);

    match cmd {
        Command::Discover { game_dir } => {
            let report = service
                .discover_tocs(game_dir.as_deref())
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_discover_human)
        }
        Command::Stats { toc_path } => {
            let report = service
                .toc_stats(&toc_path)
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_stats_human)
        }
        Command::Search {
            toc_path,
            game_dir,
            pattern,
            mode,
            extension,
            kind,
            offset,
            limit,
        } => {
            let mut opts = SearchOptions::new()
                .with_mode(mode)
                .with_offset(offset)
                .with_limit(limit);
            if let Some(p) = toc_path {
                opts = opts.with_toc_path(p);
            }
            if let Some(g) = game_dir {
                opts = opts.with_game_dir(g);
            }
            if let Some(pat) = pattern {
                opts = opts.with_pattern(pat);
            }
            if let Some(ext) = extension {
                opts = opts.with_extension(ext);
            }
            if let Some(k) = kind {
                opts = opts.with_kind(k);
            }
            let report = service
                .search(&opts)
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_search_human)
        }
        Command::Inspect { toc_path, entry } => {
            let report = service
                .inspect(&toc_path, &entry)
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_inspect_human)
        }
        Command::Extract {
            toc_path,
            entry,
            out_path,
            preserve_path,
        } => {
            let report = service
                .extract_raw(&toc_path, &entry, &out_path, preserve_path)
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_extract_human)
        }
        Command::ExportTexture {
            toc_path,
            entry,
            out_dir,
            format,
            preserve_path,
        } => {
            let report = service
                .export_texture(&toc_path, &entry, &out_dir, format, preserve_path)
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_export_texture_human)
        }
        Command::ExportModel {
            toc_path,
            entry,
            out_dir,
            format,
            preserve_path,
        } => {
            let report = service
                .export_model(&toc_path, &entry, &out_dir, format, preserve_path)
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            emit_output(global.json, &report, print_export_model_human)
        }
        Command::Mcp => {
            let mut server = McpServer::new(service);
            if global.verbose {
                server = server.with_verbose(true);
            }
            server
                .run_stdio()
                .map_err(|e| CliError::Runtime(format!("MCP stdio I/O error: {e}")))
        }
        Command::Help(_) | Command::Version | Command::Register(_) => Ok(()),
    }
}

fn emit_output<T: serde::Serialize>(
    as_json: bool,
    value: &T,
    human_fn: fn(&T),
) -> Result<(), CliError> {
    if as_json {
        let encoded = serde_json::to_string_pretty(value)
            .map_err(|e| CliError::Runtime(format!("JSON serialization failed: {e}")))?;
        println!("{encoded}");
    } else {
        human_fn(value);
    }
    Ok(())
}

fn parse_cli(args: &[String]) -> Result<(GlobalFlags, Command), CliError> {
    let mut global = GlobalFlags::default();
    if args.is_empty() {
        return Ok((global, Command::Help(None)));
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok((global, Command::Help(None))),
            "-V" | "--version" => return Ok((global, Command::Version)),
            "--json" => {
                global.json = true;
                i += 1;
            }
            "--no-cache" => {
                global.disk_cache = false;
                i += 1;
            }
            "--verbose" => {
                global.verbose = true;
                i += 1;
            }
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
                i += 1;
            }
            "--oodle-dll" => {
                global.oodle_dll = Some(PathBuf::from(next_value(args, &mut i)?));
                i += 1;
            }
            "--keyfile" => {
                global.keyfile = Some(PathBuf::from(next_value(args, &mut i)?));
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown global option: {other}")));
            }
            _ => break,
        }
    }

    if i >= args.len() {
        return Ok((global, Command::Help(None)));
    }

    let sub = args[i].as_str();
    let rest = &args[i + 1..];

    if sub == "help" {
        return Ok((global, Command::Help(rest.first().cloned())));
    }
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok((global, Command::Help(Some(sub.to_string()))));
    }

    let cmd = match sub {
        "discover" => parse_discover(rest, &mut global)?,
        "stats" => parse_stats(rest, &mut global)?,
        "search" => parse_search(rest, &mut global)?,
        "inspect" => parse_inspect(rest, &mut global)?,
        "extract" => parse_extract(rest, &mut global)?,
        "export-texture" => parse_export_texture(rest, &mut global)?,
        "export-model" => parse_export_model(rest, &mut global)?,
        "mcp" => parse_mcp(rest, &mut global)?,
        "register" => parse_register(rest, &mut global)?,
        other => return Err(CliError::Usage(format!("unknown subcommand: {other}"))),
    };

    Ok((global, cmd))
}

fn try_consume_global_flag(
    args: &[String],
    idx: &mut usize,
    global: &mut GlobalFlags,
) -> Result<bool, CliError> {
    match args[*idx].as_str() {
        "--json" => {
            global.json = true;
            Ok(true)
        }
        "--no-cache" => {
            global.disk_cache = false;
            Ok(true)
        }
        "--verbose" => {
            global.verbose = true;
            Ok(true)
        }
        "--oodle-dll" => {
            global.oodle_dll = Some(PathBuf::from(next_value(args, idx)?));
            Ok(true)
        }
        "--keyfile" => {
            global.keyfile = Some(PathBuf::from(next_value(args, idx)?));
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn next_value<'a>(args: &'a [String], idx: &mut usize) -> Result<&'a str, CliError> {
    let flag = &args[*idx];
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("missing value for {flag}")))
}

fn parse_discover(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut game_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--game-dir" => {
                game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown option for discover: {other}")));
            }
            pos => {
                if game_dir.is_some() {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
                game_dir = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }
    Ok(Command::Discover { game_dir })
}

fn parse_stats(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut toc_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--toc" | "--toc-path" => {
                toc_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown option for stats: {other}")));
            }
            pos => {
                if toc_path.is_some() {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
                toc_path = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }
    let toc_path = toc_path.ok_or_else(|| CliError::Usage("stats requires <toc_path>".into()))?;
    Ok(Command::Stats { toc_path })
}

fn parse_search(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut toc_path: Option<PathBuf> = None;
    let mut game_dir: Option<PathBuf> = None;
    let mut pattern: Option<String> = None;
    let mut mode = SearchMode::Substring;
    let mut extension: Option<String> = None;
    let mut kind: Option<AssetKind> = None;
    let mut offset = 0usize;
    let mut limit = 50usize;

    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--toc" | "--toc-path" => {
                toc_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--game-dir" => {
                game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--pattern" | "-p" => {
                pattern = Some(next_value(args, &mut i)?.to_string());
            }
            "--mode" | "-m" => {
                let raw = next_value(args, &mut i)?;
                mode = SearchMode::from_str(raw).map_err(CliError::Usage)?;
            }
            "--ext" | "--extension" => {
                extension = Some(next_value(args, &mut i)?.to_string());
            }
            "--kind" | "-k" => {
                let raw = next_value(args, &mut i)?;
                kind = Some(AssetKind::from_str(raw).map_err(CliError::Usage)?);
            }
            "--offset" => {
                let raw = next_value(args, &mut i)?;
                offset = raw
                    .parse::<usize>()
                    .map_err(|_| CliError::Usage(format!("invalid --offset value: {raw}")))?;
            }
            "--limit" | "-n" => {
                let raw = next_value(args, &mut i)?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| CliError::Usage(format!("invalid --limit value: {raw}")))?;
                if limit == 0 {
                    return Err(CliError::Usage("--limit must be >= 1".into()));
                }
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown option for search: {other}")));
            }
            pos => {
                if pattern.is_none() {
                    pattern = Some(pos.to_string());
                } else {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
            }
        }
        i += 1;
    }

    Ok(Command::Search {
        toc_path,
        game_dir,
        pattern,
        mode,
        extension,
        kind,
        offset,
        limit,
    })
}

fn parse_inspect(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut toc_path: Option<PathBuf> = None;
    let mut entry: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--toc" | "--toc-path" => {
                toc_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--entry" => {
                entry = Some(next_value(args, &mut i)?.to_string());
            }
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown option for inspect: {other}")));
            }
            pos => {
                if toc_path.is_none() {
                    toc_path = Some(PathBuf::from(pos));
                } else if entry.is_none() {
                    entry = Some(pos.to_string());
                } else {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
            }
        }
        i += 1;
    }

    let toc_path =
        toc_path.ok_or_else(|| CliError::Usage("inspect requires <toc_path> <entry>".into()))?;
    let entry =
        entry.ok_or_else(|| CliError::Usage("inspect requires <entry> (path or numeric ID)".into()))?;
    Ok(Command::Inspect {
        toc_path,
        entry: EntrySelector::parse(&entry),
    })
}

fn parse_extract(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut toc_path: Option<PathBuf> = None;
    let mut entry: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut preserve_path: Option<bool> = None;

    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--toc" | "--toc-path" => {
                toc_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--entry" => {
                entry = Some(next_value(args, &mut i)?.to_string());
            }
            "--out" | "--out-path" | "--out-dir" | "-o" => {
                out_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--preserve-path" => preserve_path = Some(true),
            "--exact" => preserve_path = Some(false),
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown option for extract: {other}")));
            }
            pos => {
                if toc_path.is_none() {
                    toc_path = Some(PathBuf::from(pos));
                } else if entry.is_none() {
                    entry = Some(pos.to_string());
                } else if out_path.is_none() {
                    out_path = Some(PathBuf::from(pos));
                } else {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
            }
        }
        i += 1;
    }

    let toc_path = toc_path
        .ok_or_else(|| CliError::Usage("extract requires <toc_path> <entry> <out_path>".into()))?;
    let entry = entry
        .ok_or_else(|| CliError::Usage("extract requires <entry> (path or numeric ID)".into()))?;
    let out_path =
        out_path.ok_or_else(|| CliError::Usage("extract requires <out_path_or_dir>".into()))?;

    Ok(Command::Extract {
        toc_path,
        entry: EntrySelector::parse(&entry),
        out_path,
        preserve_path,
    })
}

fn parse_export_texture(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut toc_path: Option<PathBuf> = None;
    let mut entry: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut format = TextureExportFormat::Both;
    let mut preserve_path = false;

    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--toc" | "--toc-path" => {
                toc_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--entry" => {
                entry = Some(next_value(args, &mut i)?.to_string());
            }
            "--out" | "--out-dir" | "-o" => {
                out_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--format" | "-f" => {
                let raw = next_value(args, &mut i)?;
                format = TextureExportFormat::from_str(raw).map_err(CliError::Usage)?;
            }
            "--preserve-path" => preserve_path = true,
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown option for export-texture: {other}"
                )));
            }
            pos => {
                if toc_path.is_none() {
                    toc_path = Some(PathBuf::from(pos));
                } else if entry.is_none() {
                    entry = Some(pos.to_string());
                } else if out_dir.is_none() {
                    out_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
            }
        }
        i += 1;
    }

    let toc_path = toc_path.ok_or_else(|| {
        CliError::Usage("export-texture requires <toc_path> <entry> <out_dir>".into())
    })?;
    let entry = entry.ok_or_else(|| {
        CliError::Usage("export-texture requires <entry> (path or numeric ID)".into())
    })?;
    let out_dir =
        out_dir.ok_or_else(|| CliError::Usage("export-texture requires <out_dir>".into()))?;

    Ok(Command::ExportTexture {
        toc_path,
        entry: EntrySelector::parse(&entry),
        out_dir,
        format,
        preserve_path,
    })
}

fn parse_export_model(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut toc_path: Option<PathBuf> = None;
    let mut entry: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut format = ModelExportFormat::All;
    let mut preserve_path = false;

    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--toc" | "--toc-path" => {
                toc_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--entry" => {
                entry = Some(next_value(args, &mut i)?.to_string());
            }
            "--out" | "--out-dir" | "-o" => {
                out_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--format" | "-f" => {
                let raw = next_value(args, &mut i)?;
                format = ModelExportFormat::from_str(raw).map_err(CliError::Usage)?;
            }
            "--preserve-path" => preserve_path = true,
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown option for export-model: {other}"
                )));
            }
            pos => {
                if toc_path.is_none() {
                    toc_path = Some(PathBuf::from(pos));
                } else if entry.is_none() {
                    entry = Some(pos.to_string());
                } else if out_dir.is_none() {
                    out_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
            }
        }
        i += 1;
    }

    let toc_path = toc_path.ok_or_else(|| {
        CliError::Usage("export-model requires <toc_path> <entry> <out_dir>".into())
    })?;
    let entry = entry.ok_or_else(|| {
        CliError::Usage("export-model requires <entry> (path or numeric ID)".into())
    })?;
    let out_dir =
        out_dir.ok_or_else(|| CliError::Usage("export-model requires <out_dir>".into()))?;

    Ok(Command::ExportModel {
        toc_path,
        entry: EntrySelector::parse(&entry),
        out_dir,
        format,
        preserve_path,
    })
}

fn parse_mcp(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut i = 0;
    while i < args.len() {
        if try_consume_global_flag(args, &mut i, global)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--game-dir" => {
                global.game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            other => {
                return Err(CliError::Usage(format!("unknown option for mcp: {other}")));
            }
        }
        i += 1;
    }
    Ok(Command::Mcp)
}

fn parse_register(args: &[String], global: &mut GlobalFlags) -> Result<Command, CliError> {
    let mut config_path: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut game_dir: Option<PathBuf> = None;
    let mut oodle_dll: Option<PathBuf> = None;
    let mut keyfile: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut server_name: Option<String> = None;
    let mut unregister = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => global.json = true,
            "--config" | "-c" => {
                config_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--exe" | "--exe-path" => {
                exe_path = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--game-dir" => {
                game_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--oodle-dll" => {
                oodle_dll = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--keyfile" => {
                keyfile = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_value(args, &mut i)?));
            }
            "--name" | "--server-name" => {
                server_name = Some(next_value(args, &mut i)?.to_string());
            }
            "--unregister" => unregister = true,
            "--dry-run" => dry_run = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown option for register: {other}"
                )));
            }
            pos => {
                if config_path.is_none() {
                    config_path = Some(PathBuf::from(pos));
                } else {
                    return Err(CliError::Usage(format!("unexpected extra argument: {pos}")));
                }
            }
        }
        i += 1;
    }

    let config_path =
        config_path.ok_or_else(|| CliError::Usage("register requires --config <path>".into()))?;
    let mut opts = RegisterOptions::new(config_path)
        .with_unregister(unregister)
        .with_dry_run(dry_run);
    if let Some(p) = exe_path {
        opts = opts.with_exe_path(p);
    }
    if let Some(p) = game_dir.or_else(|| global.game_dir.clone()) {
        opts = opts.with_game_dir(p);
    }
    if let Some(p) = oodle_dll.or_else(|| global.oodle_dll.clone()) {
        opts = opts.with_oodle_dll(p);
    }
    if let Some(p) = keyfile.or_else(|| global.keyfile.clone()) {
        opts = opts.with_keyfile(p);
    }
    if let Some(p) = cache_dir {
        opts = opts.with_cache_dir(p);
    }
    if let Some(name) = server_name {
        opts = opts.with_server_name(name);
    }
    Ok(Command::Register(opts))
}

fn print_register_human(report: &RegisterReport) {
    match report.action() {
        RegisterAction::Registered => {
            println!(
                "Registered '{}' in {} (command: {})",
                report.server_name(),
                report.config_path(),
                report.command().unwrap_or_default()
            );
            if let Some(bak) = report.backup_path() {
                println!("Backup: {bak}");
            }
        }
        RegisterAction::Unregistered => {
            println!(
                "Unregistered '{}' from {}",
                report.server_name(),
                report.config_path()
            );
            if let Some(bak) = report.backup_path() {
                println!("Backup: {bak}");
            }
        }
        RegisterAction::NotFound => {
            println!(
                "Server '{}' not found in {}; no changes made.",
                report.server_name(),
                report.config_path()
            );
        }
        RegisterAction::Preview => {
            println!("Dry run (no changes written to {}):", report.config_path());
            if let Some(json) = report.preview_json() {
                print!("{json}");
            }
        }
    }
}

fn print_discover_human(report: &DiscoverTocsReport) {
    println!("Game directory: {}", report.game_dir());
    println!("Discovered TOCs: {}", report.total_tocs());
    for toc in report.tocs() {
        println!(
            "  [{}] {} ({} bytes, {} .sdfdata files)",
            toc.module(),
            toc.path(),
            toc.file_size(),
            toc.sdfdata_count()
        );
    }
}

fn print_stats_human(report: &TocStatsReport) {
    println!("TOC: {}", report.toc_path());
    println!(
        "Version: {}  Game ID: {}  Entries: {}  Cached: {}",
        report.version(),
        report.game_id(),
        report.entry_count(),
        report.from_cache()
    );
    println!(
        "Encrypted: {}  Compressed: {}  Uncompressed: {} B  Compressed: {} B",
        report.encrypted_entries(),
        report.compressed_entries(),
        report.total_uncompressed_bytes(),
        report.total_compressed_bytes()
    );
    if !report.locales().is_empty() {
        println!("Locales: {}", report.locales().join(", "));
    }
    if !report.c_layer_tags().is_empty() {
        println!("C-layer tags: {}", report.c_layer_tags().join(", "));
    }
    println!("Asset kinds:");
    for (kind, count) in report.kind_counts() {
        println!("  {kind:<14} {count}");
    }
    if !report.top_extensions().is_empty() {
        println!("Top extensions:");
        for ext in report.top_extensions().iter().take(15) {
            println!("  .{:<18} {}", ext.extension(), ext.count());
        }
    }
}

fn print_search_human(report: &SearchReport) {
    println!(
        "Matches: {} (showing {} from offset {}, searched {} TOC(s))",
        report.total_matches(),
        report.returned(),
        report.offset(),
        report.searched_tocs().len()
    );
    for hit in report.hits() {
        let enc = if hit.is_encrypted() { " [enc]" } else { "" };
        println!(
            "  #{:<7} {:<12} {:>10} B{}  {}",
            hit.id(),
            hit.kind(),
            hit.uncompressed_size(),
            enc,
            hit.path()
        );
    }
}

fn print_inspect_human(report: &InspectReport) {
    println!("TOC: {}", report.toc_path());
    println!(
        "Entry #{}: {} (kind={}, assembled={} B, chunks={}, encrypted={})",
        report.entry_id(),
        report.path(),
        report.kind(),
        report.assembled_size(),
        report.chunks().len(),
        report.is_encrypted()
    );
    if let Some(warn) = report.decode_warning() {
        println!("Decode warning: {warn}");
    }
    match report.details() {
        InspectDetails::Texture(tex) => {
            println!(
                "Texture [{:?}]: {}x{}x{} (array={}, mips={}, DXGI={} / {})",
                tex.container_kind(),
                tex.width(),
                tex.height(),
                tex.depth(),
                tex.array_size(),
                tex.mip_count(),
                tex.dxgi_format(),
                tex.dxgi_name()
            );
        }
        InspectDetails::Model(model) => {
            println!(
                "Model [MMB v{}]: {} mesh(es), {} bone(s), {} vertices, {} triangles",
                model.version(),
                model.mesh_count(),
                model.bone_count(),
                model.total_vertices(),
                model.total_triangles()
            );
            for mesh in model.meshes() {
                println!(
                    "  mesh {}: {} verts, {} tris, {} lods, {} UV ch",
                    mesh.name(),
                    mesh.vertex_count(),
                    mesh.triangle_count(),
                    mesh.lod_count(),
                    mesh.uv_channel_count()
                );
            }
            for bone in model.bones().iter().take(32) {
                println!(
                    "  bone [{}] {} (parent={})",
                    bone.index(),
                    bone.name(),
                    bone.raw_parent_index()
                );
            }
            if model.bones().len() > 32 {
                println!("  ... ({} more bones)", model.bones().len() - 32);
            }
        }
        InspectDetails::Material(mat) => {
            let ver = mat
                .version()
                .map(|v| format!(" v{v}"))
                .unwrap_or_default();
            println!(
                "Material [{:?}{ver}]: parent={} shader={}",
                mat.format(),
                mat.parent().unwrap_or("<none>"),
                mat.shader_file().unwrap_or("<none>")
            );
            for tex in mat.textures() {
                println!("  texture {} [{}] = {}", tex.name(), tex.slot(), tex.path());
            }
        }
        InspectDetails::Text(txt) => {
            println!(
                "Text ({} bytes, {} lines):\n{}",
                txt.byte_len(),
                txt.line_count(),
                txt.preview()
            );
        }
        InspectDetails::Binary(bin) => {
            println!(
                "Binary ({} bytes): magic={} ({})",
                bin.byte_len(),
                bin.magic_hex(),
                bin.magic_ascii()
            );
        }
    }
}

fn print_extract_human(report: &ExtractRawReport) {
    println!(
        "Extracted #{} {} -> {} ({} bytes)",
        report.entry_id(),
        report.entry_path(),
        report.output_path(),
        report.bytes_written()
    );
}

fn print_export_texture_human(report: &ExportTextureReport) {
    println!(
        "Exported texture #{} {} ({}x{}, {} mips, {}):",
        report.entry_id(),
        report.entry_path(),
        report.width(),
        report.height(),
        report.mip_count(),
        report.dxgi_format_name()
    );
    for file in report.files_written() {
        println!("  [{}] {} ({} bytes)", file.format(), file.path(), file.bytes());
    }
}

fn print_export_model_human(report: &ExportModelReport) {
    println!(
        "Exported model #{} {} (MMB v{}, {} meshes, {} bones, {} verts, {} tris):",
        report.entry_id(),
        report.entry_path(),
        report.version(),
        report.mesh_count(),
        report.bone_count(),
        report.total_vertices(),
        report.total_triangles()
    );
    for file in report.files_written() {
        println!("  [{}] {} ({} bytes)", file.format(), file.path(), file.bytes());
    }
}

fn print_help(subcommand: Option<&str>) {
    match subcommand {
        Some("discover") => println!(
            "Usage: hunter-mcp discover [--game-dir <dir>] [--json]\n\n\
             Find Snowdrop .sdftoc archives inside a game directory."
        ),
        Some("stats") => println!(
            "Usage: hunter-mcp stats <toc_path> [--json]\n\n\
             Show header metadata, locales, asset kind counts and top extensions."
        ),
        Some("search") => println!(
            "Usage: hunter-mcp search [--toc <toc_or_dir>] [--game-dir <dir>] [--pattern <pat>]\n\
             \x20      [--mode substring|glob|regex] [--ext <ext>] [--kind <kind>]\n\
             \x20      [--offset <n>] [--limit <n>] [--json]\n\n\
             Search entries in one .sdftoc or across discovered TOCs."
        ),
        Some("inspect") => println!(
            "Usage: hunter-mcp inspect <toc_path> <entry> [--json]\n\n\
             Inspect entry chunks and decode texture, model, skeleton, material or text metadata."
        ),
        Some("extract") => println!(
            "Usage: hunter-mcp extract <toc_path> <entry> <out_path_or_dir> [--preserve-path|--exact] [--json]\n\n\
             Extract assembled asset bytes (embedded header and chunks)."
        ),
        Some("export-texture") => println!(
            "Usage: hunter-mcp export-texture <toc_path> <entry> <out_dir> [--format dds|png|both] [--preserve-path] [--json]\n\n\
             Decode a Snowdrop texture and write DDS, PNG or both."
        ),
        Some("export-model") => println!(
            "Usage: hunter-mcp export-model <toc_path> <entry> <out_dir> [--format obj|gltf|skeleton|all] [--preserve-path] [--json]\n\n\
             Decode an MMB model and write OBJ, glTF, skeleton JSON or all."
        ),
        Some("mcp") => println!(
            "Usage: hunter-mcp mcp [--game-dir <dir>] [--oodle-dll <path>] [--keyfile <path>] [--no-cache] [--verbose]\n\n\
             Run the newline-delimited JSON-RPC 2.0 stdio MCP server."
        ),
        Some("register") => println!(
            "Usage: hunter-mcp register --config <path> [--exe <path>] [--game-dir <dir>]\n\
             \x20      [--oodle-dll <path>] [--keyfile <path>] [--cache-dir <dir>]\n\
             \x20      [--name <server>] [--unregister] [--dry-run] [--json]\n\n\
             Add, update or remove the Hunter-MCP entry inside mcpServers in a client JSON config.\n\
             Defaults --exe to the running binary and writes a .bak backup before overwriting."
        ),
        _ => println!(
            "hunter-mcp {VERSION} - Snowdrop archive CLI and stdio MCP server\n\n\
             Usage: hunter-mcp [global options] <subcommand> [options]\n\n\
             Subcommands:\n\
             \x20 discover        Find .sdftoc archives under a game directory\n\
             \x20 stats           Show header, locale, kind and extension stats for a TOC\n\
             \x20 search          Search entries in one TOC or across a game directory\n\
             \x20 inspect         Inspect entry chunks and decoded asset metadata\n\
             \x20 extract         Extract assembled asset bytes\n\
             \x20 export-texture  Convert STF or DDS texture to DDS, PNG or both\n\
             \x20 export-model    Export MMB model to OBJ, glTF, skeleton JSON or all\n\
             \x20 mcp             Start the JSON-RPC 2.0 stdio MCP server\n\
             \x20 register        Register or unregister Hunter-MCP in an MCP client config\n\n\
             Global options:\n\
             \x20 --json               Emit JSON output\n\
             \x20 --game-dir <path>    Override HUNTER_DEFAULT_GAME_DIR\n\
             \x20 --oodle-dll <path>   Override HUNTER_OODLE_DLL\n\
             \x20 --keyfile <path>     Override HUNTER_KEYFILE\n\
             \x20 --no-cache           Skip on-disk .hmci TOC index cache\n\
             \x20 --verbose            Log MCP diagnostics to stderr\n\
             \x20 -V, --version        Print version\n\
             \x20 -h, --help           Show help (pass a subcommand for details)\n\n\
             Environment:\n\
             \x20 HUNTER_DEFAULT_GAME_DIR  Default game root directory\n\
             \x20 HUNTER_OODLE_DLL         Path to oo2core_9_win64.dll\n\
             \x20 HUNTER_KEYFILE           Path to hunter-keys.json for encrypted archives\n\
             \x20 HUNTER_CACHE_DIR         Directory for .hmci TOC cache files\n\
             \x20 HUNTER_MCP_LOG           Set to 1 to log MCP diagnostics to stderr"
        ),
    }
}
