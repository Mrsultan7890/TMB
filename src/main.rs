mod global;
mod mcp;
mod packer;
mod scanner;
mod security;
mod state;

use std::path::Path;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "tmb",
    version,
    about = "Token Management Bridge — portable AI context and session handoffs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create local TMB state and show MCP client configuration.
    Init(InitArgs),
    /// Scan the current repository and print indexed file/symbol counts.
    Scan,
    /// Save a session goal, summary, and one or more next steps.
    Note(NoteArgs),
    /// Compile a token-budgeted Markdown handoff snapshot.
    Pack(PackArgs),
    /// Audit repository files, secrets, and TMB Git isolation.
    Audit,
    /// Run the MCP JSON-RPC server over stdio.
    Serve,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Back up and add TMB to recognized existing global MCP client configs.
    #[arg(long)]
    global: bool,
}

#[derive(Debug, Args)]
struct NoteArgs {
    #[arg(long)]
    goal: String,
    #[arg(long)]
    summary: String,
    #[arg(long = "next", value_name = "STEP", action = clap::ArgAction::Append)]
    next_steps: Vec<String>,
}

#[derive(Debug, Args)]
struct PackArgs {
    #[arg(long, default_value_t = 4000)]
    max_tokens: usize,
    /// Copy the resulting handoff using the available system clipboard utility.
    #[arg(long)]
    copy: bool,
    /// Update TMB context blocks in existing agent instruction files.
    #[arg(long)]
    sync_docs: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init(args) => initialize(Path::new("."), args),
        Commands::Scan => scan(Path::new(".")),
        Commands::Note(args) => note(Path::new("."), args),
        Commands::Pack(args) => pack(Path::new("."), args),
        Commands::Audit => audit(Path::new(".")),
        Commands::Serve => mcp::serve(Path::new(".")).await,
    }
}

fn initialize(root: &Path, args: InitArgs) -> Result<()> {
    let root = root.canonicalize().context("resolving current directory")?;
    let _state = state::StateStore::open(&root)?;
    ensure_tmb_ignored(&root)?;
    println!("TMB initialized in {}", root.display());
    println!("\nVS Code (.vscode/mcp.json):");
    print_json(&serde_json::json!({
        "servers": {
            "tmb": {
                "type": "stdio",
                "command": "tmb",
                "args": ["serve"]
            }
        }
    }))?;
    println!("\nClaude Desktop / Cursor (MCP server configuration):");
    print_json(&serde_json::json!({
        "mcpServers": {
            "tmb": {
                "command": "tmb",
                "args": ["serve"]
            }
        }
    }))?;
    if args.global {
        let outcomes = global::configure_existing_clients()?;
        if outcomes.is_empty() {
            println!("\nNo recognized global MCP configuration files found; none were changed.");
        } else {
            println!("\nGlobal MCP configurations:");
            let failed = outcomes
                .iter()
                .any(|outcome| outcome.status.starts_with("error:"));
            for outcome in outcomes {
                println!("  {} — {}", outcome.path, outcome.status);
            }
            if failed {
                anyhow::bail!("one or more global MCP configurations could not be updated");
            }
        }
    }
    Ok(())
}

fn ensure_tmb_ignored(root: &Path) -> Result<()> {
    let path = root.join(".gitignore");
    let existing = match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            anyhow::bail!("refusing to update non-regular file {}", path.display());
        }
        Ok(_) => {
            std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if security::has_tmb_ignore_entry(&existing) {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(".tmb/\n");
    security::atomic_write(&path, updated.as_bytes())
}

fn scan(root: &Path) -> Result<()> {
    let map = scanner::scan_repository(root)?;
    let mut store = state::StateStore::open(root)?;
    store.save_scan(&map)?;
    println!("Indexed files: {}", map.files.len());
    println!("Extracted symbols: {}", map.symbol_count());
    for file in &map.files {
        println!(
            "  {:>4} symbols  {:>6} lines  {}",
            file.symbols.len(),
            file.line_count,
            file.path
        );
    }
    Ok(())
}

fn note(root: &Path, args: NoteArgs) -> Result<()> {
    let mut store = state::StateStore::open(root)?;
    store.save_note(&args.goal, &args.summary, &args.next_steps)?;
    println!("Handoff note saved to .tmb/state.db");
    Ok(())
}

fn pack(root: &Path, args: PackArgs) -> Result<()> {
    let snapshot = packer::pack_repository(root, args.max_tokens)?;
    println!("Handoff written to .tmb/handoff.md");
    println!("Indexed files: {}", snapshot.indexed_files);
    println!("Extracted symbols: {}", snapshot.symbol_count);
    println!("Raw tokens (approx.): {}", snapshot.raw_tokens);
    println!("Packed tokens (approx.): {}", snapshot.packed_tokens);
    println!(
        "Token savings: {} ({:.1}%)",
        snapshot.saved_tokens, snapshot.savings_percent
    );
    if args.sync_docs {
        let outcomes = packer::sync_instruction_docs(root, &snapshot.markdown)?;
        if outcomes.is_empty() {
            println!("No existing agent instruction files found; no docs were changed.");
        } else {
            println!("Synced agent instruction files:");
            for outcome in outcomes {
                println!(
                    "  {} — {}",
                    outcome.path,
                    if outcome.updated {
                        "updated"
                    } else {
                        "already current"
                    }
                );
            }
        }
    }
    if args.copy {
        match packer::copy_to_clipboard(&snapshot.markdown)? {
            Some(program) => println!("Copied handoff to clipboard using {program}."),
            None => eprintln!(
                "Clipboard unavailable: install wl-copy, xclip, or xsel (Linux), or use the platform clipboard utility."
            ),
        }
    }
    Ok(())
}

fn audit(root: &Path) -> Result<()> {
    let report = security::audit_repository(root)?;
    println!(
        ".tmb/ Git ignore: {}",
        if report.tmb_ignored { "PASS" } else { "FAIL" }
    );
    println!(
        "Tracked/staged .tmb paths: {}",
        report.tracked_tmb_paths.len()
    );
    for path in &report.tracked_tmb_paths {
        println!("  {path}");
    }
    println!("Sensitive paths found: {}", report.sensitive_paths.len());
    for path in &report.sensitive_paths {
        println!("  {path} (blocked; contents not read)");
    }
    println!(
        "High-confidence secret matches: {}",
        report.high_confidence_secret_paths.len()
    );
    for path in &report.high_confidence_secret_paths {
        println!("  {path}");
    }
    println!(
        "Heuristic secret candidates (review; not confirmed): {}",
        report.heuristic_secret_candidate_paths.len()
    );
    for path in &report.heuristic_secret_candidate_paths {
        println!("  {path}");
    }
    if report.handoff_exists {
        println!(
            ".tmb/handoff.md secret scan: {}",
            if report.handoff_has_unredacted_secrets {
                "FAIL"
            } else {
                "PASS"
            }
        );
    } else {
        println!(".tmb/handoff.md secret scan: not generated");
    }
    println!("Files content-scanned: {}", report.scanned_files);
    if report.unsafe_state_directory {
        println!("TMB state directory: FAIL (unsafe file or symlink)");
    }
    if report.is_clean() {
        println!("Audit result: PASS");
        Ok(())
    } else {
        println!("Audit result: FAIL");
        anyhow::bail!("repository security audit found issues")
    }
}
fn print_json(value: &serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ensure_tmb_ignored;
    use std::fs;

    #[test]
    fn init_ignore_update_is_idempotent() {
        let root = tempfile::tempdir().expect("temporary directory");
        fs::write(root.path().join(".gitignore"), "target/\n").expect("write ignore");
        ensure_tmb_ignored(root.path()).expect("update ignore");
        ensure_tmb_ignored(root.path()).expect("repeat update");
        let contents = fs::read_to_string(root.path().join(".gitignore")).expect("read ignore");
        assert_eq!(contents.matches(".tmb/").count(), 1);
    }
}
