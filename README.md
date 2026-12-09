# TMB — Token Management Bridge

![TMB architecture: repository scanning, AST pruning, redaction, packing, and MCP handoff](assets/tmb-architecture.png)

TMB is a local-first Rust CLI and Model Context Protocol (MCP) server for carrying useful project context and session handoffs between AI coding assistants and development environments. It builds a compact, reviewable repository snapshot and exposes context tools to MCP clients over standard input/output (stdio).

**PyPI package:** [`tmb-mcp` 0.1.0](https://pypi.org/project/tmb-mcp/0.1.0/)

**Installed command / Rust crate:** `tmb`

The PyPI distribution installs the `tmb` executable; the Rust crate and command name remain `tmb`.

## Release status

`tmb-mcp` version `0.1.0` is published on PyPI. The tagged GitHub Actions release workflow builds wheel artifacts for Linux manylinux2014 (x86_64 and aarch64), macOS (Intel and Apple Silicon), and Windows (x86_64). Artifacts are uploaded to the workflow run; publishing to PyPI is a separate manual step.

The previous Actions run reported hosted-runner acquisition, capacity, and internal server errors, including a macOS arm64 capacity notice. No compiler or source-code errors were shown in that run. Such runner availability failures are separate from build correctness; rerun the workflow when hosted capacity is available.

Linux wheel builds use manylinux2014 and pass `-D_BSD_SOURCE` for Tree-sitter's endian conversions on older glibc. A local wheel built on a newer Linux system may have a newer manylinux tag than the release workflow's wheels.

Secret detection is best-effort, not a security certification. Review audit findings and generated handoffs before sharing them with an external model.

## Features

- Scans repositories while respecting `.gitignore`, excluding sensitive paths, and extracting structural symbols with Tree-sitter.
- Saves the current goal, summary, next steps, active files, and recent Git context in local SQLite state under `.tmb/`.
- Generates a token-budgeted `.tmb/handoff.md` snapshot containing handoff state, Git delta, and a pruned repository map.
- Optionally copies the snapshot to the system clipboard or syncs it into marked blocks in supported instruction files with `tmb pack --sync-docs`.
- Audits sensitive paths, secret matches, heuristic secret candidates, `.tmb/` ignore status, tracked TMB state, and generated handoff content.
- Exposes repository-map and handoff tools to MCP clients through JSON-RPC 2.0 over stdio.
- Keeps scanning and state local; TMB does not upload project files or call an AI provider.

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

### From PyPI (published)

Install the published `tmb-mcp` distribution with either `pipx` (isolated CLI install) or `pip`:

```bash
pipx install tmb-mcp
# or
python -m pip install tmb-mcp
tmb --version
```

Both install the `tmb` executable. The PyPI distribution is named `tmb-mcp`; the Rust crate and command remain `tmb`.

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
maturin build --release --out dist
```

This builds a wheel for the current platform. For release wheels across Linux, macOS, and Windows, push a version tag and download the artifacts from that GitHub Actions run. The workflow does not publish to PyPI automatically.

## Quick start

Run TMB from the repository you want to carry context for. `tmb init` creates the ignored `.tmb/` state directory and prints MCP configuration snippets:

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

`tmb --version` prints the installed CLI version.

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

`tmb scan` indexes the current repository and prints each included path, line count, and extracted symbol count. It respects `.gitignore` and excludes sensitive, binary, and oversized files. For supported languages it uses Tree-sitter to retain structural declarations while omitting function bodies. Unsupported file types contribute line counts and up to 40 Markdown headings or top-level export lines, not full file contents.

`tmb note` saves a goal, summary, and one or more next steps in `.tmb/state.db`. `tmb pack` combines that state, recent Git context, and the pruned repository map in `.tmb/handoff.md`. Its token counts use a `characters / 4` estimate, not a model tokenizer; `--max-tokens` limits the packed snapshot using that estimate.

`tmb pack --sync-docs` updates the managed TMB context block in existing `AGENTS.md`, `CLAUDE.md`, and `.github/copilot-instructions.md` files, preserving content outside the block. The optional `--copy` tries the available platform clipboard utility.

`tmb audit` exits unsuccessfully if the `.tmb/` ignore guard is missing, TMB state is tracked, sensitive paths are present, or secret candidates are found. Known token formats and private-key blocks are reported as **high-confidence matches**; secret-like assignments are reported separately as **heuristic candidates** for manual review. Obvious test/example/placeholder values are omitted from findings. This classification does not weaken redaction: secret-like assignments and token-shaped placeholders are still redacted before persistence or MCP output. Audit prints paths and counts rather than secret values, and sensitive files/directories are blocked from content scanning.

`tmb serve` runs the MCP server over stdio. It supports `initialize`, `tools/list`, and `tools/call`, and exposes `get_repo_map`, `get_handoff_state`, and `save_handoff_note`. JSON-RPC responses go to stdout; diagnostics go to stderr.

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
