**Hunter-MCP** is a Windows Rust CLI and stdio Model Context Protocol (MCP)
server for Snowdrop `.sdftoc` and `.sdfdata` archives. It discovers archives,
searches virtual paths, inspects textures, models and `BV2`/`BVM` materials,
extracts raw entries and exports `STF`/`DDS` textures and `MMB` models (OBJ,
glTF and skeleton JSON).

> [!NOTE]
> Coded by LLM agents and tested only during mod development for
> *Avatar: Frontiers of Pandora*.

## Installation

Clone the repository and build the Windows x64 release binary with Rust:

```powershell
git clone https://github.com/Starodubysko/hunter-sdf-mcp.git
cd hunter-sdf-mcp
cargo build --release
```

This writes `target\release\hunter-mcp.exe`.

Oodle-compressed archives require `oo2core_9_win64.dll` (proprietary software of
Epic Games / RAD Game Tools, not bundled). Lookup order: `--oodle-dll`,
`HUNTER_OODLE_DLL`, executable directory and working directory.

Encrypted `v37` to `v42` archives require a JSON keyfile matching
[keys.example.json](keys.example.json) (`v22` and `v23` are unencrypted). Lookup
order: `--keyfile`, `HUNTER_KEYFILE`, `hunter-keys.json` next to the executable
and `hunter-keys.json` in the working directory.

Optional environment variables:

- `HUNTER_DEFAULT_GAME_DIR` sets the default game directory.
- `HUNTER_OODLE_DLL` sets the path to `oo2core_9_win64.dll`.
- `HUNTER_KEYFILE` sets the path to `hunter-keys.json`.
- `HUNTER_CACHE_DIR` overrides `%TEMP%\hunter-mcp-cache` for `.hmci` cache
  files.
- `HUNTER_MCP_LOG=1` writes MCP diagnostics to `stderr`.

Register the server in an MCP client config (writes a `.bak` backup before
editing):

```powershell
.\target\release\hunter-mcp.exe register `
    --config "C:\path\to\mcp_config.json" `
    --game-dir "C:\Games\GameDir" `
    --oodle-dll "C:\Tools\oo2core_9_win64.dll" `
    --keyfile "C:\Tools\hunter-keys.json"
```

`--exe` defaults to the running binary. Other flags: `--cache-dir`, `--name`
(default `hunter`), `--dry-run`, `--unregister` and `--json`.

## Architecture

See [HUNTER_SDF_SPEC.md](docs/HUNTER_SDF_SPEC.md) for the binary container and
asset format specification.

```mermaid
flowchart LR
    subgraph core["Core Library"]
        decompress["decompress (zlib, ciphers, keyfile, Oodle FFI)"] --> sdf["sdf (TOC parser, trie index, reader)"]
        sdf --> formats["formats (STF/DDS, MMB, BV2/BVM)"]
        formats --> service["service (archive service and cache)"]
    end

    archives[".sdftoc and .sdfdata"] --> sdf
    oodle["oo2core_9_win64.dll (user-supplied)"] --> decompress
    keys["hunter-keys.json (user-supplied)"] --> decompress
    cache[".hmci disk cache"] <--> sdf

    service --> cli["main (hunter-mcp CLI)"]
    service --> mcp["mcp (JSON-RPC 2.0 stdio server)"]
    cli --> outputs["DDS, PNG, OBJ, glTF, JSON, raw"]
    mcp <--> client["MCP Client"]
```

## CLI Usage

Run `hunter-mcp [global flags] <subcommand> [options]`. Pass `--json` on any
subcommand for JSON output.

```text
Global flags: --json, --game-dir, --oodle-dll, --keyfile, --no-cache, --verbose, -V, -h

discover        [--game-dir <dir>]
                List .sdftoc archives
stats           <toc_path>
                Header, locales, kinds and extensions
search          [--toc <path>] [--game-dir <dir>] [--pattern <text>] [--mode <mode>]
                [--ext <ext>] [--kind <kind>] [--offset <n>] [--limit <n>]
                Paginated entry hits
inspect         <toc_path> <entry>
                Chunks and decoded asset metadata
extract         <toc_path> <entry> <out_path> [--preserve-path | --exact]
                Raw header and chunk bytes
export-texture  <toc_path> <entry> <out_dir> [--format dds|png|both] [--preserve-path]
                DDS and PNG files
export-model    <toc_path> <entry> <out_dir> [--format obj|gltf|skeleton|all] [--preserve-path]
                OBJ, glTF and skeleton JSON
mcp             [--game-dir <dir>] [--oodle-dll <path>] [--keyfile <path>] [--no-cache] [--verbose]
                JSON-RPC 2.0 stdio server
register        --config <path> [--exe <path>] [--game-dir <dir>] [--oodle-dll <path>]
                [--keyfile <path>] [--cache-dir <dir>] [--name <server>] [--unregister] [--dry-run]
                Add, update or remove mcpServers entry
```

Examples:

```powershell
.\target\release\hunter-mcp.exe discover --game-dir "C:\Games\GameDir"

.\target\release\hunter-mcp.exe stats "C:\Games\GameDir\module\sdf\pc\data\sdf.sdftoc"

.\target\release\hunter-mcp.exe search --toc "C:\Games\GameDir\module\sdf\pc\data\sdf.sdftoc" --pattern hero --ext dds --limit 20

.\target\release\hunter-mcp.exe inspect "C:\Games\GameDir\module\sdf\pc\data\sdf.sdftoc" "assets/characters/hero.mmb" --json

.\target\release\hunter-mcp.exe export-texture "C:\Games\GameDir\module\sdf\pc\data\sdf.sdftoc" "assets/textures/hero_d.dds" .\out\tex --format both

.\target\release\hunter-mcp.exe export-model "C:\Games\GameDir\module\sdf\pc\data\sdf.sdftoc" "assets/characters/hero.mmb" .\out\model --format all
```

## MCP Server

Start the server with `hunter-mcp mcp`. It reads newline-delimited JSON-RPC 2.0
requests on `stdin`, writes responses on `stdout` and logs diagnostics to
`stderr`. Supported methods are `initialize`, `notifications/initialized`,
`ping`, `tools/list` and `tools/call`.

Exposed tools (`?` marks optional arguments):

- `hunter_discover_tocs` (`game_dir?`) lists `.sdftoc` archives.
- `hunter_toc_stats` (`toc_path`) returns header, locales, kinds and extensions.
- `hunter_search` (`toc_path?`, `game_dir?`, `pattern?`, `mode?`, `extension?`,
  `kind?`, `offset?`, `limit?`) returns paginated entry hits.
- `hunter_inspect` (`toc_path`, `entry`) decodes texture, model, material, text
  or binary metadata.
- `hunter_extract_raw` (`toc_path`, `entry`, `out_path`, `preserve_path?`)
  writes assembled asset bytes.
- `hunter_export_texture` (`toc_path`, `entry`, `out_dir`, `format?`,
  `preserve_path?`) exports DDS and PNG files.
- `hunter_export_model` (`toc_path`, `entry`, `out_dir`, `format?`,
  `preserve_path?`) exports OBJ, glTF and skeleton JSON.

## How to Contribute

Install the Rust toolchain from [rustup.rs](https://rustup.rs/), fork the
repository and clone your fork.

Build and run the test suite:

```powershell
cargo build
cargo test
```

Check formatting and lints before opening a pull request:

```powershell
cargo fmt --check
cargo clippy --all-targets
```

Open a pull request with a summary of your change and test results.

## License

[MIT](LICENSE) © 2026 Starodubysko

Third-party crate licenses are listed in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Hunter-MCP is not
affiliated with Ubisoft, Massive Entertainment, Epic Games / RAD Game Tools or
the third-party [Hunter](https://dtzxporter.com/tools/hunter) utility.
