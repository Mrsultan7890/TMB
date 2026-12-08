# TMB — Token Management Bridge

![TMB architecture: repository scanning, AST pruning, redaction, packing, and MCP handoff](assets/tmb-architecture.png)

TMB v0.1.0 is a local-first Rust CLI and Model Context Protocol (MCP) server for carrying useful project context and session handoffs between AI models and coding environments. It replaces repeated “please inspect this repository first” prompts with a compact, reviewable snapshot and a small set of tools that compatible MCP clients can call.

## What it does

- Indexes repositories while honoring `.gitignore`; skips credential files and TMB's private state directory.
- Uses Tree-sitter to extract structural symbols from nine language families without copying function bodies into the repository map.
- Keeps a local session goal, summary, next steps, active-file list, and recent Git delta in SQLite.
- Compiles a Markdown handoff to a requested approximate token budget.
- Can copy a handoff to the system clipboard and sync it into marked blocks in existing agent instruction files.
- Can audit a repository for sensitive paths, unredacted secret candidates, and accidentally tracked TMB state.
- Can optionally back up and update recognized, existing global MCP client configurations.
- Serves the repository map and session state through JSON-RPC 2.0 MCP over stdio.
- Redacts common credentials before text is saved or returned. Source files are scanned locally and are not copied into the SQLite database.

## Release status

The v0.1.0 release build has been verified with the Rust test suite, strict Clippy, repository audit, MCP stdio round-trip, and a Maturin wheel build/install smoke test on Linux. Version tags (`v*`) trigger GitHub Actions builds for Linux manylinux2014 (x86_64 and aarch64), macOS (Intel and Apple Silicon), and Windows (x86_64); the generated wheels are uploaded as workflow artifacts and are not published to PyPI automatically. Secret detection is best-effort, not a security certification; review audit results and generated handoffs before sharing them with an external model.

The local Linux smoke-test wheel was tagged `manylinux_2_39_x86_64`; the release workflow targets the broader manylinux2014 baseline. Validate the first workflow run and install its artifacts on the intended platforms before publishing a broader platform matrix.

## Supported Languages & AST Extraction

| Language | Extensions | Structural symbols |
| --- | --- | --- |
| Rust | `.rs` | Functions, methods, structs, enums, traits, type declarations, imports |
| Python | `.py`, `.pyi` | Functions, methods, classes, imports |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` | Functions, methods, classes, enums, imports, arrow-function variables |
| Dart | `.dart` | Functions, methods, classes, enums, mixins, extensions, imports |
| TypeScript / TSX | `.ts`, `.tsx` | Functions, methods and signatures, classes, interfaces, enums, type aliases, imports |
| Go | `.go` | Functions, methods and interface signatures, type declarations, imports |
| C | `.c`, `.h` | Function definitions/prototypes, structs, enums, includes |
| C++ | `.cpp`, `.hpp` | Function definitions/prototypes, classes, structs, enums, includes |
| Java | `.java` | Methods, constructors, classes, interfaces, enums, records, imports |

For these languages, TMB records declaration signatures and structural names while omitting function bodies. Unsupported extensions and files that produce no symbols fall back to line counts and up to 40 Markdown headings or top-level export lines; they do not stop a repository scan. Files over the scanner's size limit, binary files, ignored paths, and sensitive paths remain excluded.

## Architecture

```text
CLI (clap) ──┬── scanner (ignore + Tree-sitter) ──┐
             ├── packer (character/token budget) ├── security (exclusions + redaction)
             ├── state (SQLite + Git metadata) ──┘
             └── MCP stdio (JSON-RPC 2.0 tools)
```

The `.tmb/` directory contains `state.db` and generated `handoff.md`; `tmb init` adds `.tmb/` to the repository's `.gitignore`. On Unix, TMB restricts the state directory and database permissions to the current user.

### Token estimate

TMB uses the documented `characters / 4` heuristic, rounded up, not a model-specific tokenizer. “Raw” counts the characters in scanned files; “packed” counts the generated Markdown handoff. Savings may be negative for very small repositories or verbose notes. The `--max-tokens` limit applies to the packed snapshot using this same heuristic.

## Install

### From PyPI

After a release is published:

```bash
python -m pip install tmb-mcp
```

The PyPI distribution is named `tmb-mcp`; it installs the `tmb` executable. The wheel is configured as a binary distribution with Maturin (`bindings = "bin"`).

### From source

Requirements: Rust/Cargo and Python with `pip` (only needed for Maturin packaging).

```bash
git clone https://github.com/Mrsultan7890/TMB.git
cd TMB
cargo install --path .
```

To build a wheel locally:

```bash
python -m pip install maturin
maturin build --release
```

## Quick start

Run TMB from the repository you want to carry context for:

```bash
cd /path/to/your/repository
tmb init                 # initialize private local state and print MCP snippets
tmb init --global        # optionally update recognized global client configs
tmb scan
tmb note \
  --goal "Ship the account settings flow" \
  --summary "API wiring is complete; UI validation remains." \
  --next "Add form tests" \
  --next "Verify the settings page in a browser"
tmb pack --max-tokens 4000 --sync-docs --copy
tmb audit
```

`tmb pack` writes `.tmb/handoff.md` and prints approximate raw/packed token counts and percentage saved. `--sync-docs` updates only existing `AGENTS.md`, `CLAUDE.md`, and `.github/copilot-instructions.md` files, preserving text outside the managed context block. `--copy` tries the available platform clipboard utility; if none is installed or available, it reports that and leaves the handoff file intact. You can also paste that file into another model/IDE when MCP integration is unavailable.

## CLI reference

```text
tmb init [--global]
tmb scan
tmb note --goal "..." --summary "..." --next "..." [--next "..."]
tmb pack [--max-tokens 4000] [--copy] [--sync-docs]
tmb audit
tmb serve
```

`tmb scan` prints each indexed path, line count, and structural symbol count. Unsupported file types contribute line counts and top-level Markdown headings or export lines, not full file contents.

`tmb audit` exits unsuccessfully if the `.tmb/` ignore guard is missing, TMB state is tracked, sensitive paths are present, or secret candidates are found. Known token formats and private-key blocks are reported as **high-confidence matches**; secret-like assignments are reported separately as **heuristic candidates** for manual review. Obvious test/example/placeholder values are omitted from findings. This classification does not weaken redaction: secret-like assignments and token-shaped placeholders are still redacted before persistence or MCP output. Audit prints paths and counts rather than secret values, and sensitive files/directories are blocked from content scanning.

### Global MCP configuration

`tmb init --global` is opt-in. It checks known VS Code, Cursor, Claude Desktop, and Codex config locations for the current user, and only updates configuration files that already exist. Before changing a file, it creates a timestamped backup beside it. Existing `tmb` entries are left unchanged, unrelated settings are preserved, and symlinked configs are skipped. The global setup uses the `tmb` executable from the client's `PATH`; use the printed project-local snippets instead if the client cannot find it.

### Clipboard and instruction-file sync

On Linux, clipboard support uses `wl-copy` (Wayland) or `xclip`/`xsel` (X11); on macOS it uses `pbcopy`; on Windows it uses `clip.exe` or `clip`. The relevant utility must be installed and available on `PATH`.

With `--sync-docs`, TMB creates or replaces the content between `<!-- TMB:CONTEXT:START -->` and `<!-- TMB:CONTEXT:END -->` in each existing supported instruction file. All content outside the markers is preserved. Malformed or repeated marker pairs are reported as errors rather than overwritten.

## MCP client configuration

Run `tmb init` to print configuration snippets. For VS Code, save the following as `.vscode/mcp.json`:

```json
{
  "servers": {
    "tmb": {
      "type": "stdio",
      "command": "tmb",
      "args": ["serve"]
    }
  }
}
```

For Claude Desktop or Cursor, use the standard MCP server entry in that client's configuration:

```json
{
  "mcpServers": {
    "tmb": {
      "command": "tmb",
      "args": ["serve"]
    }
  }
}
```

The MCP server exposes:

| Tool | Purpose |
| --- | --- |
| `get_repo_map` | Returns a secret-redacted repository map within `max_tokens` (default 4,000). |
| `get_handoff_state` | Returns the saved goal, summary, next steps, active files, and recent Git context. |
| `save_handoff_note` | Saves a goal, summary, and next-step list to local SQLite. |

The server uses newline-delimited JSON-RPC 2.0 on stdin/stdout. Diagnostics are sent to stderr; stdout is reserved for protocol messages.

## Security and privacy

- Sensitive files are excluded before content reads: `.env` and `.env.*` (except `.env.example` and `.env.sample`), PEM/key/container/Java keystore files, Android `key.properties` and `local.properties`, `id_rsa*`, `id_ed25519*`, `credentials.json`, `service-account*.json`, `.ssh/`, `.gnupg/`, and `.tmb/`.
- Common AWS, OpenAI-style, GitHub, Google, Slack, bearer, assignment-style, and private-key-block patterns are redacted before persistence, document sync, or MCP output.
- `.tmb/` is added to `.gitignore` by `tmb init`; `tmb audit` checks ignore behavior and tracked/staged TMB paths. On Unix, TMB restricts the state directory and database permissions to the current user.
- Global MCP setup is never implicit: `--global` is required. Existing config files are backed up before changes, and symlinked files are not edited.
- `.gitignore` is respected. Large files and files that appear binary are skipped.
- Git context is collected using argument-based `git` subprocess calls; no shell is invoked.
- TMB does not upload files or call an AI provider. The MCP client controls what context it sends onward.
- Detection is heuristic and cannot guarantee that every secret is recognized. Audit results and generated handoffs should be reviewed before sharing; `.env.example` and `.env.sample` are intentionally allowed.

## Development

```bash
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo run -- --help
```

The tests cover credential redaction and exclusions, Tree-sitter extraction and ignore behavior, token-budget enforcement, SQLite note persistence, MCP request handling, idempotent instruction-file sync, global config backups/injection, clipboard-unavailable handling, and audit findings.
