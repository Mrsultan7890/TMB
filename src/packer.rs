use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::scanner::{scan_repository, RepositoryMap};
use crate::security::{atomic_write, redact_secrets};
use crate::state::{HandoffState, StateStore};

const CONTEXT_START: &str = "<!-- TMB:CONTEXT:START -->";
const CONTEXT_END: &str = "<!-- TMB:CONTEXT:END -->";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocSyncOutcome {
    pub path: String,
    pub updated: bool,
}

#[derive(Debug, Clone, Copy)]
struct ClipboardCommand {
    program: &'static str,
    args: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq)]
pub struct PackedSnapshot {
    pub markdown: String,
    pub raw_tokens: usize,
    pub packed_tokens: usize,
    pub saved_tokens: isize,
    pub savings_percent: f64,
    pub indexed_files: usize,
    pub symbol_count: usize,
}

struct BudgetWriter {
    output: String,
    max_chars: usize,
    used_chars: usize,
}

impl BudgetWriter {
    fn new(max_tokens: usize) -> Self {
        Self {
            output: String::new(),
            max_chars: max_tokens.saturating_mul(4),
            used_chars: 0,
        }
    }

    fn line(&mut self, value: &str) {
        self.push(value);
        self.push("\n");
    }

    fn push(&mut self, value: &str) {
        let remaining = self.max_chars.saturating_sub(self.used_chars);
        for character in value.chars().take(remaining) {
            self.output.push(character);
            self.used_chars += 1;
        }
    }
}

pub fn compile_handoff(
    map: &RepositoryMap,
    handoff: &HandoffState,
    max_tokens: usize,
) -> Result<PackedSnapshot> {
    if max_tokens == 0 {
        bail!("max_tokens must be greater than zero");
    }
    let mut writer = BudgetWriter::new(max_tokens);
    writer.line("# TMB Handoff");
    writer.line("");
    writer.line("## Session Handoff State");
    writer.line(&format!(
        "- Goal: {}",
        redact_secrets(&handoff.goal)?.replace('\n', " ")
    ));
    writer.line(&format!(
        "- Summary: {}",
        redact_secrets(&handoff.summary)?.replace('\n', " ")
    ));
    writer.line("- Next steps:");
    if handoff.next_steps.is_empty() {
        writer.line("  - (none recorded)");
    } else {
        for step in &handoff.next_steps {
            writer.line(&format!("  - {}", redact_secrets(step)?.replace('\n', " ")));
        }
    }
    if !handoff.active_files.is_empty() {
        writer.line("- Active files:");
        for file in &handoff.active_files {
            writer.line(&format!("  - {}", redact_secrets(file)?));
        }
    }

    writer.line("");
    writer.line("## Recent Git Delta");
    if handoff.git.is_git_repository {
        writer.line("### Status");
        let status = if handoff.git.status.is_empty() {
            "(clean)".to_owned()
        } else {
            redact_secrets(&handoff.git.status)?
        };
        writer.line(&status);
        writer.line("### Diff stat");
        let diff_stat = if handoff.git.diff_stat.is_empty() {
            "(no unstaged diff)".to_owned()
        } else {
            redact_secrets(&handoff.git.diff_stat)?
        };
        writer.line(&diff_stat);
        writer.line("### Recent commits");
        if handoff.git.recent_commits.is_empty() {
            writer.line("(none)");
        } else {
            for commit in &handoff.git.recent_commits {
                writer.line(&redact_secrets(commit)?);
            }
        }
    } else {
        writer.line("(not a git repository)");
    }

    writer.line("");
    writer.line("## Pruned Repository Map");
    append_repository_map(&mut writer, map)?;

    let packed_chars = writer.output.chars().count();
    let raw_tokens = tokens_for_chars(map.raw_chars);
    let packed_tokens = tokens_for_chars(packed_chars);
    if packed_tokens > max_tokens {
        bail!("internal error: packed snapshot exceeded its token budget");
    }
    let saved_tokens = raw_tokens as isize - packed_tokens as isize;
    let savings_percent = if raw_tokens == 0 {
        0.0
    } else {
        saved_tokens as f64 * 100.0 / raw_tokens as f64
    };

    Ok(PackedSnapshot {
        markdown: writer.output,
        raw_tokens,
        packed_tokens,
        saved_tokens,
        savings_percent,
        indexed_files: map.files.len(),
        symbol_count: map.symbol_count(),
    })
}

pub fn compile_repository_map(map: &RepositoryMap, max_tokens: usize) -> Result<String> {
    if max_tokens == 0 {
        bail!("max_tokens must be greater than zero");
    }
    let mut writer = BudgetWriter::new(max_tokens);
    writer.line("# Pruned Repository Map");
    append_repository_map(&mut writer, map)?;
    Ok(writer.output)
}

pub fn pack_repository(root: &Path, max_tokens: usize) -> Result<PackedSnapshot> {
    let map = scan_repository(root)?;
    let mut state = StateStore::open(root)?;
    state.save_scan(&map)?;
    let handoff = state.load_handoff()?;
    let packed = compile_handoff(&map, &handoff, max_tokens)?;
    write_snapshot(root, &packed.markdown)?;
    Ok(packed)
}

pub fn render_repository_map(root: &Path, max_tokens: usize) -> Result<String> {
    let map = scan_repository(root)?;
    let mut state = StateStore::open(root)?;
    state.save_scan(&map)?;
    compile_repository_map(&map, max_tokens)
}

pub fn sync_instruction_docs(root: &Path, snapshot: &str) -> Result<Vec<DocSyncOutcome>> {
    let snapshot = redact_secrets(snapshot)?;
    let documents = [
        root.join("AGENTS.md"),
        root.join("CLAUDE.md"),
        root.join(".github/copilot-instructions.md"),
    ];
    let mut outcomes = Vec::new();
    for path in documents {
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()));
            }
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!(
                    "refusing to update non-regular instruction file {}",
                    path.display()
                );
            }
            Ok(_) => {}
        }
        let current = std::fs::read_to_string(&path)
            .with_context(|| format!("reading instruction file {}", path.display()))?;
        let updated_content = update_context_block(&current, &snapshot)?;
        let updated = updated_content != current;
        if updated {
            atomic_write(&path, updated_content.as_bytes())?;
        }
        outcomes.push(DocSyncOutcome {
            path: path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned(),
            updated,
        });
    }
    Ok(outcomes)
}

fn update_context_block(existing: &str, snapshot: &str) -> Result<String> {
    let context = snapshot
        .replace(CONTEXT_START, "&lt;!-- TMB:CONTEXT:START --&gt;")
        .replace(CONTEXT_END, "&lt;!-- TMB:CONTEXT:END --&gt;");
    let block = format!("{CONTEXT_START}\n{}\n{CONTEXT_END}", context.trim_end());
    let start_count = existing.matches(CONTEXT_START).count();
    let end_count = existing.matches(CONTEXT_END).count();
    match (start_count, end_count) {
        (0, 0) => {
            let prefix = existing.trim_end();
            if prefix.is_empty() {
                Ok(format!("{block}\n"))
            } else {
                Ok(format!("{prefix}\n\n{block}\n"))
            }
        }
        (1, 1) => {
            let start = existing
                .find(CONTEXT_START)
                .context("missing context start marker")?;
            let end_marker = existing
                .find(CONTEXT_END)
                .context("missing context end marker")?;
            if end_marker < start {
                bail!("context end marker appears before its start marker");
            }
            let end = end_marker + CONTEXT_END.len();
            Ok(format!(
                "{}{}{}",
                &existing[..start],
                block,
                &existing[end..]
            ))
        }
        _ => bail!("instruction file must contain zero or one complete TMB context block"),
    }
}

pub fn copy_to_clipboard(text: &str) -> Result<Option<&'static str>> {
    copy_to_clipboard_with_candidates(text, &clipboard_programs(), std::env::var_os("PATH"))
}

fn copy_to_clipboard_with_candidates(
    text: &str,
    programs: &[ClipboardCommand],
    path: Option<OsString>,
) -> Result<Option<&'static str>> {
    let Some(command) = programs
        .iter()
        .copied()
        .find(|command| program_available(command.program, path.as_deref()))
    else {
        return Ok(None);
    };

    let mut child = Command::new(command.program)
        .args(command.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting clipboard utility {}", command.program))?;
    let mut stdin = child
        .stdin
        .take()
        .context("clipboard utility did not accept stdin")?;
    let write_result = stdin.write_all(text.as_bytes());
    drop(stdin);
    let output = child
        .wait_with_output()
        .with_context(|| format!("waiting for clipboard utility {}", command.program))?;
    write_result.with_context(|| format!("writing handoff to {}", command.program))?;
    if !output.status.success() {
        bail!(
            "clipboard utility {} exited with {}",
            command.program,
            output.status
        );
    }
    Ok(Some(command.program))
}

fn clipboard_programs() -> Vec<ClipboardCommand> {
    #[cfg(target_os = "linux")]
    {
        let mut programs = Vec::new();
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            programs.push(ClipboardCommand {
                program: "wl-copy",
                args: &[],
            });
        }
        if std::env::var_os("DISPLAY").is_some() {
            programs.extend([
                ClipboardCommand {
                    program: "xclip",
                    args: &["-selection", "clipboard"],
                },
                ClipboardCommand {
                    program: "xsel",
                    args: &["--clipboard", "--input"],
                },
            ]);
        }
        programs
    }
    #[cfg(target_os = "macos")]
    {
        vec![ClipboardCommand {
            program: "pbcopy",
            args: &[],
        }]
    }
    #[cfg(target_os = "windows")]
    {
        vec![
            ClipboardCommand {
                program: "clip.exe",
                args: &[],
            },
            ClipboardCommand {
                program: "clip",
                args: &[],
            },
        ]
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

fn program_available(program: &str, path: Option<&OsStr>) -> bool {
    let Some(path) = path else {
        return false;
    };
    std::env::split_paths(&path).any(|directory| directory.join(program).is_file())
}

fn append_repository_map(writer: &mut BudgetWriter, map: &RepositoryMap) -> Result<()> {
    for file in &map.files {
        writer.line(&format!(
            "### {} ({} lines)",
            redact_secrets(&file.path)?,
            file.line_count
        ));
        if file.symbols.is_empty() && file.fallback.is_empty() {
            writer.line("(no structural symbols found)");
        }
        for symbol in &file.symbols {
            writer.line(&format!(
                "- L{} **{}** `{}` — {}",
                symbol.line,
                redact_secrets(&symbol.kind)?,
                redact_secrets(&symbol.name)?,
                redact_secrets(&symbol.signature)?.replace('\n', " ")
            ));
        }
        for item in &file.fallback {
            writer.line(&format!("- {}", redact_secrets(item)?.replace('\n', " ")));
        }
    }
    Ok(())
}

fn write_snapshot(root: &Path, markdown: &str) -> Result<()> {
    let state_dir = root.join(".tmb");
    std::fs::create_dir_all(&state_dir)
        .with_context(|| format!("creating {}", state_dir.display()))?;
    let destination = state_dir.join("handoff.md");
    atomic_write(&destination, redact_secrets(markdown)?.as_bytes())
}

fn tokens_for_chars(chars: usize) -> usize {
    chars.saturating_add(3) / 4
}

#[cfg(test)]
mod tests {
    use super::{compile_handoff, tokens_for_chars, update_context_block};
    use crate::scanner::{FileSummary, RepositoryMap, Symbol};
    use crate::state::{GitContext, HandoffState};

    fn fixture() -> (RepositoryMap, HandoffState) {
        let symbols = (0..100)
            .map(|index| Symbol {
                kind: "function".to_owned(),
                name: format!("handler_{index}"),
                signature: format!("fn handler_{index}(input: &str) -> Result<()>"),
                line: index + 1,
            })
            .collect();
        (
            RepositoryMap {
                files: vec![FileSummary {
                    path: "src/lib.rs".to_owned(),
                    line_count: 500,
                    symbols,
                    fallback: Vec::new(),
                }],
                raw_chars: 20_000,
            },
            HandoffState {
                goal: "Complete the API".to_owned(),
                summary: "Core handlers are implemented".to_owned(),
                next_steps: vec!["Run integration tests".to_owned()],
                active_files: vec!["src/lib.rs".to_owned()],
                git: GitContext {
                    is_git_repository: true,
                    status: " M src/lib.rs".to_owned(),
                    diff_stat: "1 file changed".to_owned(),
                    recent_commits: vec!["abc123 implement handlers".to_owned()],
                },
            },
        )
    }

    #[test]
    fn enforces_token_budget_and_reports_savings() {
        let (map, handoff) = fixture();
        let packed = compile_handoff(&map, &handoff, 128).expect("pack within budget");
        assert!(packed.packed_tokens <= 128);
        assert_eq!(
            packed.packed_tokens,
            tokens_for_chars(packed.markdown.chars().count())
        );
        assert!(packed.raw_tokens > packed.packed_tokens);
        assert!(packed.savings_percent > 0.0);
    }

    #[test]
    fn rejects_zero_token_budget() {
        let (map, handoff) = fixture();
        assert!(compile_handoff(&map, &handoff, 0).is_err());
    }

    #[test]
    fn sync_block_preserves_surrounding_document_and_is_idempotent() {
        let original = "# Project\n\nKeep this introduction.\n";
        let once = update_context_block(original, "## Context\nSafe summary").expect("sync");
        let twice = update_context_block(&once, "## Context\nSafe summary").expect("repeat sync");
        assert_eq!(once, twice);
        assert!(twice.starts_with("# Project\n\nKeep this introduction.\n\n"));
        assert_eq!(twice.matches("<!-- TMB:CONTEXT:START -->").count(), 1);
        assert_eq!(twice.matches("<!-- TMB:CONTEXT:END -->").count(), 1);
    }

    #[test]
    fn sync_block_replaces_only_the_marked_region() {
        let original = concat!(
            "before\n",
            "<!-- TMB:CONTEXT:START -->\nold\n<!-- TMB:CONTEXT:END -->\n",
            "after\n"
        );
        let updated = update_context_block(original, "new context").expect("replace block");
        assert!(updated.starts_with("before\n"));
        assert!(updated.ends_with("after\n"));
        assert!(updated.contains("\nnew context\n"));
        assert!(!updated.contains("\nold\n"));
    }

    #[test]
    fn sync_block_rejects_malformed_markers() {
        assert!(update_context_block("<!-- TMB:CONTEXT:START -->\nno end", "context").is_err());
    }

    #[test]
    fn clipboard_absence_is_a_recoverable_result() {
        let directory = tempfile::tempdir().expect("empty PATH directory");
        let result = super::copy_to_clipboard_with_candidates(
            "handoff",
            &[super::ClipboardCommand {
                program: "tmb-no-such-clipboard-utility",
                args: &[],
            }],
            Some(directory.path().as_os_str().to_owned()),
        )
        .expect("missing clipboard is not fatal");
        assert_eq!(result, None);
    }
}
