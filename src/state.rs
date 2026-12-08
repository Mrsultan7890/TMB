use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

use crate::scanner::RepositoryMap;
use crate::security::{is_sensitive_path, redact_secrets};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitContext {
    pub is_git_repository: bool,
    pub status: String,
    pub diff_stat: String,
    pub recent_commits: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoffState {
    pub goal: String,
    pub summary: String,
    pub next_steps: Vec<String>,
    pub active_files: Vec<String>,
    pub git: GitContext,
}

pub struct StateStore {
    root: PathBuf,
    connection: Connection,
}

impl StateStore {
    pub fn open(root: &Path) -> Result<Self> {
        let root = root
            .canonicalize()
            .with_context(|| format!("resolving repository root {}", root.display()))?;
        let state_dir = root.join(".tmb");
        match std::fs::symlink_metadata(&state_dir) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                anyhow::bail!(
                    "{} must be a real directory, not a symlink or file",
                    state_dir.display()
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&state_dir)
                    .with_context(|| format!("creating {}", state_dir.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", state_dir.display()));
            }
        }
        set_private_directory_permissions(&state_dir)?;

        let database = state_dir.join("state.db");
        if let Ok(metadata) = std::fs::symlink_metadata(&database) {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                anyhow::bail!(
                    "{} must be a regular file, not a symlink",
                    database.display()
                );
            }
        }
        let connection = Connection::open(&database)
            .with_context(|| format!("opening {}", database.display()))?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS state (
                 key TEXT PRIMARY KEY NOT NULL,
                 value TEXT NOT NULL,
                 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
             );
             CREATE TABLE IF NOT EXISTS active_files (
                 path TEXT PRIMARY KEY NOT NULL,
                 symbol_count INTEGER NOT NULL,
                 line_count INTEGER NOT NULL
             );",
        )?;
        set_private_file_permissions(&database)?;
        Ok(Self { root, connection })
    }

    pub fn save_note(&mut self, goal: &str, summary: &str, next_steps: &[String]) -> Result<()> {
        let goal = redact_secrets(goal)?;
        let summary = redact_secrets(summary)?;
        let next_steps = next_steps
            .iter()
            .map(|step| redact_secrets(step))
            .collect::<Result<Vec<_>>>()?;
        let next_steps = serde_json::to_string(&next_steps)?;

        let transaction = self.connection.transaction()?;
        set_state_value(&transaction, "goal", &goal)?;
        set_state_value(&transaction, "summary", &summary)?;
        set_state_value(&transaction, "next_steps", &next_steps)?;
        let git = collect_git_context(&self.root)?;
        set_state_value(&transaction, "git_context", &serde_json::to_string(&git)?)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn save_scan(&mut self, map: &RepositoryMap) -> Result<()> {
        let transaction = self.connection.transaction()?;
        transaction.execute("DELETE FROM active_files", [])?;
        {
            let mut statement = transaction.prepare(
                "INSERT INTO active_files (path, symbol_count, line_count) VALUES (?1, ?2, ?3)",
            )?;
            for file in &map.files {
                let path = redact_secrets(&file.path)?;
                statement.execute(params![
                    path,
                    file.symbols.len() as i64,
                    file.line_count as i64
                ])?;
            }
        }
        let git = collect_git_context(&self.root)?;
        set_state_value(&transaction, "git_context", &serde_json::to_string(&git)?)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn load_handoff(&self) -> Result<HandoffState> {
        let goal = self.state_value("goal")?.unwrap_or_default();
        let summary = self.state_value("summary")?.unwrap_or_default();
        let next_steps = self
            .state_value("next_steps")?
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .context("decoding saved next steps")?
            .unwrap_or_default();

        let active_files = {
            let mut statement = self
                .connection
                .prepare("SELECT path FROM active_files ORDER BY path")?;
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let current_git = collect_git_context(&self.root)?;
        self.connection.execute(
            "INSERT INTO state (key, value, updated_at) VALUES ('git_context', ?1, CURRENT_TIMESTAMP)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
            [serde_json::to_string(&current_git)?],
        )?;
        let git = self
            .state_value("git_context")?
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .context("decoding saved git context")?
            .unwrap_or_default();

        Ok(HandoffState {
            goal,
            summary,
            next_steps,
            active_files,
            git,
        })
    }

    fn state_value(&self, key: &str) -> Result<Option<String>> {
        self.connection
            .query_row("SELECT value FROM state WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()
            .with_context(|| format!("loading saved state field {key}"))
    }
}

fn set_state_value(transaction: &Transaction<'_>, key: &str, value: &str) -> Result<()> {
    transaction.execute(
        "INSERT INTO state (key, value, updated_at) VALUES (?1, ?2, CURRENT_TIMESTAMP)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
        params![key, value],
    )?;
    Ok(())
}

fn collect_git_context(root: &Path) -> Result<GitContext> {
    let status = run_git(root, &["status", "--short"])?;
    if status.is_none() {
        return Ok(GitContext::default());
    }

    let status = filter_git_output(status.as_deref().unwrap_or_default(), true);
    let diff_stat = run_git(root, &["diff", "--stat"])?
        .map(|output| filter_git_output(&output, false))
        .unwrap_or_default();
    let commits: Vec<String> = run_git(root, &["log", "-5", "--pretty=format:%h %s"])?
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    Ok(GitContext {
        is_git_repository: true,
        status: redact_secrets(&status)?,
        diff_stat: redact_secrets(&diff_stat)?,
        recent_commits: commits
            .iter()
            .map(|commit| redact_secrets(commit))
            .collect::<Result<Vec<_>>>()?,
    })
}

fn filter_git_output(output: &str, porcelain_status: bool) -> String {
    output
        .lines()
        .filter(|line| {
            let path = if porcelain_status {
                line.get(3..).unwrap_or_default()
            } else {
                line.rsplit_once('|').map_or("", |(path, _)| path)
            };
            !path
                .split(" -> ")
                .map(str::trim)
                .map(|path| path.trim_matches('"'))
                .any(|path| is_sensitive_path(Path::new(path)))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn run_git(root: &Path, args: &[&str]) -> Result<Option<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .context("running git to collect recent repository context")?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    ))
}

#[cfg(unix)]
fn set_private_directory_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("restricting permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restricting permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{filter_git_output, StateStore};

    #[test]
    fn notes_are_redacted_before_persistence() {
        let root = tempfile::tempdir().expect("temporary directory");
        let mut state = StateStore::open(root.path()).expect("open state");
        let api_key_label = ["api_", "key"].concat();
        let client_secret_label = ["client_", "secret"].concat();
        state
            .save_note(
                &format!("Build with {api_key_label}={}", "supersecretvalue123"),
                "Done",
                &[format!("{client_secret_label}={}", "anothersecret123")],
            )
            .expect("save note");
        let loaded = state.load_handoff().expect("load state");
        assert!(loaded.goal.contains("[REDACTED]"));
        assert!(!loaded.goal.contains("supersecretvalue123"));
        assert!(loaded.next_steps[0].contains("[REDACTED]"));
    }

    #[test]
    fn git_delta_omits_sensitive_paths() {
        let status = filter_git_output(" M .env\n M src/main.rs\n?? .tmb/\n", true);
        assert_eq!(status, " M src/main.rs");
        let diff = filter_git_output(".env | 1 +\nsrc/main.rs | 2 ++\n 2 files changed", false);
        assert_eq!(diff, "src/main.rs | 2 ++\n 2 files changed");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_state_directory() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("temporary root");
        let outside = tempfile::tempdir().expect("temporary outside directory");
        symlink(outside.path(), root.path().join(".tmb")).expect("create state symlink");
        assert!(StateStore::open(root.path()).is_err());
        assert!(!outside.path().join("state.db").exists());
    }
}
