use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use toml_edit::{value, Array, DocumentMut, Item, Table};

use crate::security::{atomic_write, redact_secrets};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOutcome {
    pub path: String,
    pub status: String,
}

#[derive(Debug, Clone)]
struct Candidate {
    path: PathBuf,
    format: ConfigFormat,
}

#[derive(Debug, Clone, Copy)]
enum ConfigFormat {
    Json(&'static str),
    CodexToml,
}

pub fn configure_existing_clients() -> Result<Vec<ConfigOutcome>> {
    let candidates = known_config_paths();
    let mut outcomes = Vec::new();
    for candidate in candidates {
        match fs::symlink_metadata(&candidate.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                outcomes.push(outcome(
                    &candidate.path,
                    format!("error inspecting file: {error}"),
                )?);
                continue;
            }
            Ok(metadata) if metadata.file_type().is_symlink() => {
                outcomes.push(outcome(
                    &candidate.path,
                    "skipped symlink for safety".to_owned(),
                )?);
                continue;
            }
            Ok(metadata) if !metadata.is_file() => {
                outcomes.push(outcome(
                    &candidate.path,
                    "skipped non-regular file".to_owned(),
                )?);
                continue;
            }
            Ok(_) => {}
        }

        let status = match inject_config(&candidate.path, candidate.format) {
            Ok(Some(backup)) => format!("updated; backup: {}", backup.display()),
            Ok(None) => "already configured; unchanged".to_owned(),
            Err(error) => format!("error: {error:#}"),
        };
        outcomes.push(outcome(&candidate.path, status)?);
    }
    Ok(outcomes)
}

fn outcome(path: &Path, status: String) -> Result<ConfigOutcome> {
    Ok(ConfigOutcome {
        path: redact_secrets(&path.to_string_lossy())?,
        status: redact_secrets(&status)?,
    })
}

fn inject_config(path: &Path, format: ConfigFormat) -> Result<Option<PathBuf>> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let updated = match format {
        ConfigFormat::Json(config_key) => {
            let mut document: Value = serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing JSON in {}", path.display()))?;
            let root = document
                .as_object_mut()
                .context("MCP configuration root must be a JSON object")?;
            let servers = root
                .entry(config_key.to_owned())
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .with_context(|| format!("{config_key} must be a JSON object"))?;
            if servers.contains_key("tmb") {
                return Ok(None);
            }
            servers.insert(
                "tmb".to_owned(),
                json!({
                    "command": "tmb",
                    "args": ["serve"]
                }),
            );
            serde_json::to_vec_pretty(&document)?
        }
        ConfigFormat::CodexToml => {
            let source = std::str::from_utf8(&bytes).context("Codex config must be UTF-8")?;
            let mut document = source
                .parse::<DocumentMut>()
                .with_context(|| format!("parsing TOML in {}", path.display()))?;
            if document.get("mcp_servers").is_none() {
                document["mcp_servers"] = Item::Table(Table::new());
            }
            let servers = document["mcp_servers"]
                .as_table_mut()
                .context("mcp_servers must be a TOML table")?;
            if servers.contains_key("tmb") {
                return Ok(None);
            }
            let mut server = Table::new();
            server["command"] = value("tmb");
            let mut args = Array::new();
            args.push("serve");
            server["args"] = value(args);
            servers["tmb"] = Item::Table(server);
            document.to_string().into_bytes()
        }
    };
    let backup = create_backup(path)?;
    atomic_write(path, &updated)?;
    Ok(Some(backup))
}

fn create_backup(path: &Path) -> Result<PathBuf> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX epoch")?
        .as_nanos();
    let file_name = path
        .file_name()
        .context("configuration path has no file name")?
        .to_string_lossy();
    let backup = path.with_file_name(format!("{file_name}.bak.{timestamp}"));
    fs::copy(path, &backup).with_context(|| format!("creating backup {}", backup.display()))?;
    Ok(backup)
}

fn known_config_paths() -> Vec<Candidate> {
    let mut candidates = Vec::new();
    if let Some(home) = home_directory() {
        #[cfg(target_os = "linux")]
        {
            candidates.extend([
                candidate(
                    home.join(".config/Code/User/mcp.json"),
                    ConfigFormat::Json("servers"),
                ),
                candidate(
                    home.join(".config/Code - Insiders/User/mcp.json"),
                    ConfigFormat::Json("servers"),
                ),
                candidate(
                    home.join(".cursor/mcp.json"),
                    ConfigFormat::Json("mcpServers"),
                ),
                candidate(
                    home.join(".config/Cursor/User/mcp.json"),
                    ConfigFormat::Json("servers"),
                ),
                candidate(
                    home.join(".config/Claude/claude_desktop_config.json"),
                    ConfigFormat::Json("mcpServers"),
                ),
                candidate(home.join(".codex/config.toml"), ConfigFormat::CodexToml),
            ]);
        }
        #[cfg(target_os = "macos")]
        {
            let support = home.join("Library/Application Support");
            candidates.extend([
                candidate(
                    support.join("Code/User/mcp.json"),
                    ConfigFormat::Json("servers"),
                ),
                candidate(
                    support.join("Code - Insiders/User/mcp.json"),
                    ConfigFormat::Json("servers"),
                ),
                candidate(
                    support.join("Cursor/User/mcp.json"),
                    ConfigFormat::Json("servers"),
                ),
                candidate(
                    support.join("Claude/claude_desktop_config.json"),
                    ConfigFormat::Json("mcpServers"),
                ),
                candidate(home.join(".codex/config.toml"), ConfigFormat::CodexToml),
            ]);
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(app_data) = std::env::var_os("APPDATA").map(PathBuf::from) {
                candidates.extend([
                    candidate(
                        app_data.join("Code/User/mcp.json"),
                        ConfigFormat::Json("servers"),
                    ),
                    candidate(
                        app_data.join("Code - Insiders/User/mcp.json"),
                        ConfigFormat::Json("servers"),
                    ),
                    candidate(
                        app_data.join("Cursor/User/mcp.json"),
                        ConfigFormat::Json("servers"),
                    ),
                    candidate(
                        app_data.join("Claude/claude_desktop_config.json"),
                        ConfigFormat::Json("mcpServers"),
                    ),
                ]);
            }
            candidates.push(candidate(
                home.join(".codex/config.toml"),
                ConfigFormat::CodexToml,
            ));
        }
    }
    candidates
}

fn candidate(path: PathBuf, format: ConfigFormat) -> Candidate {
    Candidate { path, format }
}

fn home_directory() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::{inject_config, ConfigFormat};
    use serde_json::Value;
    use std::fs;

    #[test]
    fn config_injection_preserves_existing_data_and_is_idempotent() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("mcp.json");
        fs::write(
            &path,
            r#"{"servers":{"other":{"command":"other"}}, "setting": true}"#,
        )
        .expect("write fixture");

        let backup = inject_config(&path, ConfigFormat::Json("servers"))
            .expect("first injection succeeds")
            .expect("first injection changes file");
        assert!(backup.is_file());
        let document: Value = serde_json::from_slice(&fs::read(&path).expect("read updated file"))
            .expect("valid JSON");
        assert_eq!(document["setting"], true);
        assert_eq!(document["servers"]["other"]["command"], "other");
        assert_eq!(document["servers"]["tmb"]["args"][0], "serve");

        assert!(inject_config(&path, ConfigFormat::Json("servers"))
            .expect("second injection succeeds")
            .is_none());
        assert_eq!(
            fs::read_dir(directory.path())
                .expect("list directory")
                .filter_map(std::result::Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains(".bak."))
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_client_config() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temporary directory");
        let target = directory.path().join("target.json");
        let link = directory.path().join("mcp.json");
        fs::write(&target, "{}").expect("write target");
        symlink(&target, &link).expect("create symlink");
        assert!(inject_config(&link, ConfigFormat::Json("servers")).is_err());
        assert_eq!(fs::read_to_string(target).expect("read target"), "{}");
    }

    #[test]
    fn codex_toml_injection_preserves_other_settings_and_is_idempotent() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("config.toml");
        fs::write(
            &path,
            "model = \"local\"\n\n[mcp_servers.other]\ncommand = \"other\"\n",
        )
        .expect("write fixture");
        let backup = inject_config(&path, ConfigFormat::CodexToml)
            .expect("Codex config update")
            .expect("config changed");
        assert!(backup.is_file());
        let document = fs::read_to_string(&path).expect("read updated config");
        assert!(document.contains("model = \"local\""));
        assert!(document.contains("[mcp_servers.tmb]"));
        assert!(document.contains("args = [\"serve\"]"));
        assert!(inject_config(&path, ConfigFormat::CodexToml)
            .expect("idempotent update")
            .is_none());
    }
}
