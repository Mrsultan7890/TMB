use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use regex::Regex;
use serde::Serialize;
use std::sync::{Arc, Mutex};
use tempfile::NamedTempFile;

const SECRET_PATTERNS: &[(&str, &str)] = &[
    (
        r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
        "[REDACTED]",
    ),
    (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[REDACTED]"),
    (
        r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        "[REDACTED]",
    ),
    (r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", "[REDACTED]"),
    (r"\bAIza[0-9A-Za-z_-]{30,}\b", "[REDACTED]"),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "[REDACTED]"),
    (r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]"),
];

const ASSIGNMENT_PATTERN: &str = r#"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|private[_-]?key|secret[_-]?key|password|token|secret)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})["']?"#;
const MAX_AUDIT_FILE_BYTES: u64 = 2_000_000;

static PATTERNS: OnceLock<Result<Vec<(Regex, &'static str)>, regex::Error>> = OnceLock::new();
static ASSIGNMENT: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct AuditReport {
    pub tmb_ignored: bool,
    pub tracked_tmb_paths: Vec<String>,
    pub sensitive_paths: Vec<String>,
    pub high_confidence_secret_paths: Vec<String>,
    pub heuristic_secret_candidate_paths: Vec<String>,
    pub unredacted_secret_paths: Vec<String>,
    pub handoff_exists: bool,
    pub handoff_has_unredacted_secrets: bool,
    pub unsafe_state_directory: bool,
    pub scanned_files: usize,
}

impl AuditReport {
    pub fn is_clean(&self) -> bool {
        self.tmb_ignored
            && self.tracked_tmb_paths.is_empty()
            && self.sensitive_paths.is_empty()
            && self.unredacted_secret_paths.is_empty()
            && !self.handoff_has_unredacted_secrets
            && !self.unsafe_state_directory
    }
}

/// Returns true for paths that must never be scanned or included in context.
pub fn is_sensitive_path(path: &Path) -> bool {
    path.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        let lower = name.to_ascii_lowercase();
        name == ".tmb"
            || lower == ".env"
            || (lower.starts_with(".env.")
                && !matches!(lower.as_str(), ".env.example" | ".env.sample"))
            || lower.starts_with("id_rsa")
            || lower.starts_with("id_ed25519")
            || lower == "credentials.json"
            || matches!(lower.as_str(), "key.properties" | "local.properties")
            || (lower.starts_with("service-account") && lower.ends_with(".json"))
            || lower == ".ssh"
            || lower == ".gnupg"
            || [".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore"]
                .iter()
                .any(|extension| lower.ends_with(extension))
    })
}

pub fn has_tmb_ignore_entry(contents: &str) -> bool {
    contents.lines().any(|line| {
        matches!(
            line.trim(),
            ".tmb" | ".tmb/" | "/.tmb" | "/.tmb/" | "**/.tmb" | "**/.tmb/"
        )
    })
}

/// Redacts known credential formats before text is persisted or returned.
pub fn redact_secrets(input: &str) -> Result<String> {
    let patterns = PATTERNS
        .get_or_init(|| {
            SECRET_PATTERNS
                .iter()
                .map(|(pattern, replacement)| {
                    Regex::new(pattern).map(|regex| (regex, *replacement))
                })
                .collect()
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("could not initialize secret redaction: {error}"))?;

    let mut redacted = input.to_owned();
    for (pattern, replacement) in patterns {
        redacted = pattern.replace_all(&redacted, *replacement).into_owned();
    }

    let assignment = ASSIGNMENT
        .get_or_init(|| Regex::new(ASSIGNMENT_PATTERN))
        .as_ref()
        .map_err(|error| anyhow::anyhow!("could not initialize secret redaction: {error}"))?;
    Ok(assignment
        .replace_all(&redacted, "$1=[REDACTED]")
        .into_owned())
}

pub fn has_unredacted_secrets(input: &str) -> Result<bool> {
    Ok(redact_secrets(input)? != input)
}

fn has_high_confidence_secrets(input: &str) -> Result<bool> {
    let patterns = PATTERNS
        .get_or_init(|| {
            SECRET_PATTERNS
                .iter()
                .map(|(pattern, replacement)| {
                    Regex::new(pattern).map(|regex| (regex, *replacement))
                })
                .collect()
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("could not initialize secret redaction: {error}"))?;
    Ok(patterns.iter().any(|(pattern, _)| {
        pattern
            .find_iter(input)
            .any(|secret| !is_obvious_high_confidence_placeholder(secret.as_str()))
    }))
}

fn has_heuristic_secret_assignments(input: &str) -> Result<bool> {
    let assignment = ASSIGNMENT
        .get_or_init(|| Regex::new(ASSIGNMENT_PATTERN))
        .as_ref()
        .map_err(|error| anyhow::anyhow!("could not initialize secret redaction: {error}"))?;
    Ok(assignment.captures_iter(input).any(|captures| {
        captures
            .get(2)
            .is_some_and(|value| !is_obvious_placeholder(value.as_str()))
    }))
}

fn is_obvious_placeholder(value: &str) -> bool {
    let normalized = value
        .trim_matches(|character: char| matches!(character, '"' | '\''))
        .to_ascii_lowercase();
    const PLACEHOLDER_PREFIXES: &[&str] = &[
        "test",
        "example",
        "placeholder",
        "dummy",
        "fake",
        "sample",
        "your",
        "changeme",
        "change_me",
        "replace_me",
        "replaceme",
        "insert",
        "redacted",
        "todo",
        "not-a-real",
        "not_a_real",
    ];
    PLACEHOLDER_PREFIXES
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
        || normalized
            .chars()
            .next()
            .is_some_and(|first| normalized.chars().all(|character| character == first))
}

fn is_obvious_high_confidence_placeholder(value: &str) -> bool {
    let normalized = value.to_ascii_lowercase();
    if normalized.starts_with("-----begin ") {
        let payload_start = normalized
            .get("-----begin ".len()..)
            .and_then(|header| header.find("-----"))
            .map(|offset| "-----begin ".len() + offset + "-----".len());
        let payload_end = payload_start.and_then(|start| {
            normalized[start..]
                .find("-----end ")
                .map(|offset| start + offset)
        });
        if let (Some(start), Some(end)) = (payload_start, payload_end) {
            let payload = value[start..end]
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            return is_obvious_placeholder(&payload);
        }
    }

    let prefixes = [
        "bearer ",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "sk-proj-",
        "sk-",
        "akia",
        "asia",
        "aiza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
    ];
    let payload = prefixes
        .iter()
        .find_map(|prefix| normalized.strip_prefix(prefix))
        .unwrap_or(&normalized);
    is_obvious_placeholder(payload)
}

pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let permissions = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            anyhow::bail!("refusing to replace non-regular file {}", path.display());
        }
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };

    let mut temporary = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temporary file in {}", parent.display()))?;
    temporary
        .write_all(contents)
        .with_context(|| format!("writing temporary file for {}", path.display()))?;
    if let Some(permissions) = permissions {
        temporary
            .as_file()
            .set_permissions(permissions)
            .with_context(|| format!("preserving permissions for {}", path.display()))?;
    } else {
        set_public_file_permissions(temporary.path())?;
    }
    temporary
        .as_file()
        .sync_all()
        .with_context(|| format!("syncing temporary file for {}", path.display()))?;
    temporary
        .persist(path)
        .with_context(|| format!("atomically replacing {}", path.display()))?;
    Ok(())
}

pub fn audit_repository(root: &Path) -> Result<AuditReport> {
    let root = root
        .canonicalize()
        .with_context(|| format!("resolving repository root {}", root.display()))?;
    let mut report = AuditReport {
        tmb_ignored: check_tmb_ignore_guard(&root)?,
        tracked_tmb_paths: tracked_tmb_paths(&root)?,
        ..AuditReport::default()
    };
    let sensitive_paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
    let mut builder = WalkBuilder::new(&root);
    let root_for_filter = Arc::new(root.clone());
    let paths_for_filter = Arc::clone(&sensitive_paths);
    builder
        .hidden(false)
        .ignore(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .parents(false)
        .filter_entry(move |entry| {
            let path = entry.path();
            if is_audit_excluded_directory(path, &root_for_filter) {
                return false;
            }
            if is_sensitive_path(path) {
                if let Ok(relative) = path.strip_prefix(root_for_filter.as_path()) {
                    if let Ok(mut paths) = paths_for_filter.lock() {
                        paths.push(relative.to_path_buf());
                    }
                }
                return false;
            }
            true
        });

    for result in builder.build() {
        let entry = result.context("repository security audit traversal failed")?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::metadata(path)
            .with_context(|| format!("reading audit metadata for {}", path.display()))?;
        if metadata.len() > MAX_AUDIT_FILE_BYTES {
            continue;
        }
        let bytes =
            fs::read(path).with_context(|| format!("reading audit file {}", path.display()))?;
        if bytes.contains(&0) {
            continue;
        }
        let source = String::from_utf8_lossy(&bytes);
        report.scanned_files += 1;
        let high_confidence = has_high_confidence_secrets(&source)?;
        let heuristic = !high_confidence && has_heuristic_secret_assignments(&source)?;
        if high_confidence || heuristic {
            let relative = path.strip_prefix(&root).unwrap_or(path).to_string_lossy();
            let relative = redact_secrets(&relative)?;
            report.unredacted_secret_paths.push(relative.clone());
            if high_confidence {
                report.high_confidence_secret_paths.push(relative);
            } else {
                report.heuristic_secret_candidate_paths.push(relative);
            }
        }
    }

    drop(builder);
    let sensitive_paths = Arc::try_unwrap(sensitive_paths)
        .map_err(|_| anyhow::anyhow!("audit traversal retained sensitive path state"))?
        .into_inner()
        .map_err(|_| anyhow::anyhow!("audit sensitive path lock was poisoned"))?;
    report.sensitive_paths = sensitive_paths
        .iter()
        .map(|path| redact_secrets(&path.to_string_lossy()))
        .collect::<Result<Vec<_>>>()?;
    report.sensitive_paths.sort();
    report.sensitive_paths.dedup();
    report.high_confidence_secret_paths.sort();
    report.high_confidence_secret_paths.dedup();
    report.heuristic_secret_candidate_paths.sort();
    report.heuristic_secret_candidate_paths.dedup();
    report.unredacted_secret_paths.sort();
    report.unredacted_secret_paths.dedup();

    let state_dir = root.join(".tmb");
    match fs::symlink_metadata(&state_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            report.unsafe_state_directory = true;
        }
        Ok(_) => {
            let handoff_path = state_dir.join("handoff.md");
            match fs::symlink_metadata(&handoff_path) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                    report.unsafe_state_directory = true;
                }
                Ok(_) => {
                    let handoff = fs::read_to_string(&handoff_path)
                        .with_context(|| format!("reading {}", handoff_path.display()))?;
                    report.handoff_exists = true;
                    report.handoff_has_unredacted_secrets = has_unredacted_secrets(&handoff)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspecting {}", handoff_path.display()));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", state_dir.display()));
        }
    }
    Ok(report)
}

fn check_tmb_ignore_guard(root: &Path) -> Result<bool> {
    let path = root.join(".gitignore");
    let contents = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Ok(false)
        }
        Ok(_) => {
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if !has_tmb_ignore_entry(&contents) {
        return Ok(false);
    }

    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "-q", ".tmb/state.db"])
        .output();
    match output {
        Ok(output) if output.status.success() => Ok(true),
        Ok(output) if output.status.code() == Some(128) => Ok(true),
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error).context("checking whether .tmb is ignored by git"),
    }
}

fn tracked_tmb_paths(root: &Path) -> Result<Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "--cached", "--", ".tmb"])
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(_) => return Ok(Vec::new()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("checking tracked TMB state"),
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(redact_secrets)
        .collect()
}

fn is_audit_excluded_directory(path: &Path, root: &Path) -> bool {
    let Some(relative) = path.strip_prefix(root).ok() else {
        return true;
    };
    relative.components().any(|component| {
        matches!(
            component,
            Component::Normal(name)
                if matches!(
                    name.to_string_lossy().as_ref(),
                    ".git" | ".tmb" | "target" | "node_modules" | ".venv" | "venv" | "dist" | "build"
                )
        )
    })
}

#[cfg(unix)]
fn set_public_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("setting permissions for {}", path.display()))
}

#[cfg(not(unix))]
fn set_public_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{audit_repository, has_unredacted_secrets, is_sensitive_path, redact_secrets};
    use std::fs;
    use std::path::Path;

    #[test]
    fn excludes_sensitive_files_and_allows_example_env_files() {
        for path in [
            ".env",
            ".env.production",
            "keys/service.pem",
            "keys/service.key",
            "keys/archive.p12",
            "keys/archive.pfx",
            "vault.kdbx",
            "android/key.properties",
            "android/local.properties",
            "signing/release.jks",
            "signing/upload.keystore",
            "id_rsa",
            "id_rsa.backup",
            "id_ed25519",
            "config/credentials.json",
            "service-account-prod.json",
            ".ssh/config",
            ".gnupg/private-keys-v1.d",
            ".tmb/state.db",
        ] {
            assert!(is_sensitive_path(Path::new(path)), "{path}");
        }
        assert!(!is_sensitive_path(Path::new(".env.example")));
        assert!(!is_sensitive_path(Path::new(".env.sample")));
        assert!(!is_sensitive_path(Path::new("src/main.rs")));
    }

    #[test]
    fn recognizes_root_anchored_tmb_ignore_entry() {
        assert!(super::has_tmb_ignore_entry("/.tmb/\n"));
        assert!(super::has_tmb_ignore_entry("**/.tmb/\n"));
        assert!(!super::has_tmb_ignore_entry("target/\n"));
    }

    #[test]
    fn redacts_common_tokens_and_private_key_blocks() {
        let openai_prefix = ["sk-", "proj-"].concat();
        let openai_value = format!("{openai_prefix}{}", "123456789012345678901234567890");
        let api_key_label = ["api_", "key"].concat();
        let bearer = ["Bearer ", "abcdefghijklmnopqrstuvwxyz", "012345"].concat();
        let aws = ["AKIA", "1234567890ABCDEF"].concat();
        let google = ["AIza", "0123456789012345678901234567890123"].concat();
        let slack = ["xoxb-", "1234567890-", "abcdefghijkl"].concat();
        let github = ["ghp_", "abcdefghijklmnopqrstuvwxyz", "012345"].concat();
        let aws_secret = ["aws-secret-", "value-123456"].concat();
        let private_key = [
            "-----BEGIN ",
            "PRIVATE KEY-----\nprivate-material\n-----END PRIVATE KEY-----",
        ]
        .concat();
        let input = format!(
            "OPENAI={openai_value}\nAuthorization: {bearer}\nAWS={aws}\nGOOGLE={google}\n\
             SLACK={slack}\nGITHUB={github}\n{api_key_label}: \"super-secret-value\"\n\
             AWS_SECRET_ACCESS_KEY={aws_secret}\n{private_key}"
        );
        let output = redact_secrets(&input).expect("redaction patterns compile");
        for secret in [
            openai_value.as_str(),
            bearer.as_str(),
            aws.as_str(),
            google.as_str(),
            slack.as_str(),
            github.as_str(),
            "super-secret-value",
            aws_secret.as_str(),
            "private-material",
        ] {
            assert!(
                !output.contains(secret),
                "secret was not redacted: {secret}"
            );
        }
        assert!(output.contains("[REDACTED]"));
        assert!(!has_unredacted_secrets(&output).expect("redaction check"));
    }

    #[test]
    fn audit_reports_secret_files_content_and_unsafe_handoff() {
        let root = tempfile::tempdir().expect("temporary root");
        fs::write(root.path().join(".gitignore"), "target/\n").expect("write ignore");
        let environment_value = ["do-not-read-", "this-value"].concat();
        fs::write(
            root.path().join(".env"),
            format!("SECRET={environment_value}\n"),
        )
        .expect("write sensitive file");
        let source_key = ["API_", "KEY"].concat();
        fs::write(
            root.path().join("app.py"),
            format!("{source_key}={}\n", "code-secret-value-123"),
        )
        .expect("write source");
        fs::create_dir(root.path().join(".tmb")).expect("create state");
        let handoff_secret = ["Bearer ", "abcdefghijklmnopqrstuvwxyz", "012345"].concat();
        fs::write(root.path().join(".tmb/handoff.md"), handoff_secret).expect("write handoff");

        let report = audit_repository(root.path()).expect("audit succeeds");
        assert!(!report.tmb_ignored);
        assert!(report.sensitive_paths.iter().any(|path| path == ".env"));
        assert!(report
            .unredacted_secret_paths
            .iter()
            .any(|path| path == "app.py"));
        assert!(report
            .heuristic_secret_candidate_paths
            .iter()
            .any(|path| path == "app.py"));
        assert!(report.handoff_exists);
        assert!(report.handoff_has_unredacted_secrets);
        assert!(!report.is_clean());
    }

    #[test]
    fn audit_separates_high_confidence_matches_and_ignores_placeholder_candidates() {
        let root = tempfile::tempdir().expect("temporary root");
        fs::write(root.path().join(".gitignore"), ".tmb/\n").expect("write ignore");

        let github_token = ["ghp_", "K7q2Vx9mP4dR8sN5wB3cH6jT1aZ0"].concat();
        fs::write(
            root.path().join("auth.js"),
            format!("const credential = \"{github_token}\";\n"),
        )
        .expect("write high-confidence fixture");

        let assignment = ["API_", "KEY"].concat();
        let candidate_value = ["live-value-", "needs-review-123"].concat();
        fs::write(
            root.path().join("config.py"),
            format!("{assignment}=\"{candidate_value}\"\n"),
        )
        .expect("write heuristic fixture");

        let placeholder_value = ["test-placeholder-", "value-123456"].concat();
        fs::write(
            root.path().join("example.env"),
            format!("{assignment}=\"{placeholder_value}\"\n"),
        )
        .expect("write placeholder fixture");
        let placeholder_token = ["ghp_", "00000000000000000000000000000000"].concat();
        fs::write(
            root.path().join("test_token.js"),
            format!("const credential = \"{placeholder_token}\";\n"),
        )
        .expect("write token placeholder fixture");
        let private_key_start = ["-----BEGIN ", "PRIVATE KEY-----\n"].concat();
        let private_key_end = ["-----END ", "PRIVATE KEY-----\n"].concat();
        let private_key = [
            private_key_start.as_str(),
            "Q7h3R9sK2mN5vX8cD4pL1wB6aZ0yT3uF\n",
            private_key_end.as_str(),
        ]
        .concat();
        fs::write(root.path().join("private.txt"), &private_key)
            .expect("write private-key fixture");
        let placeholder_key = [
            private_key_start.as_str(),
            "placeholder-key-material\n",
            private_key_end.as_str(),
        ]
        .concat();
        fs::write(root.path().join("example-key.txt"), &placeholder_key)
            .expect("write key placeholder fixture");

        let report = audit_repository(root.path()).expect("audit succeeds");
        assert_eq!(
            report.high_confidence_secret_paths,
            ["auth.js", "private.txt"]
        );
        assert_eq!(report.heuristic_secret_candidate_paths, ["config.py"]);
        assert!(report
            .unredacted_secret_paths
            .contains(&"auth.js".to_owned()));
        assert!(report
            .unredacted_secret_paths
            .contains(&"config.py".to_owned()));
        assert!(!report
            .unredacted_secret_paths
            .contains(&"example.env".to_owned()));
        assert!(!report
            .unredacted_secret_paths
            .contains(&"test_token.js".to_owned()));
        assert!(!report
            .unredacted_secret_paths
            .contains(&"example-key.txt".to_owned()));

        let redacted = redact_secrets(&format!("{assignment}={placeholder_value}"))
            .expect("redaction stays enabled for placeholders");
        assert!(!redacted.contains(&placeholder_value));
        assert!(redacted.contains("[REDACTED]"));
        let redacted = redact_secrets(&placeholder_token)
            .expect("provider-token redaction stays enabled for placeholders");
        assert!(!redacted.contains(&placeholder_token));
        assert!(redacted.contains("[REDACTED]"));
        let redacted = redact_secrets(&placeholder_key)
            .expect("private-key block redaction stays enabled for placeholders");
        assert!(!redacted.contains("placeholder-key-material"));
    }
}
