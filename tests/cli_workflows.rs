use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run_tmb(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tmb"))
        .args(args)
        .current_dir(root)
        .output()
        .expect("run tmb binary")
}

fn initialize_git(root: &Path) {
    let output = Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(root)
        .output()
        .expect("git is installed for integration tests");
    assert!(output.status.success());
}

#[test]
fn pack_sync_docs_preserves_unmanaged_content_and_does_not_duplicate_markers() {
    let root = tempfile::tempdir().expect("temporary repository");
    initialize_git(root.path());
    fs::create_dir(root.path().join("src")).expect("create source directory");
    fs::write(
        root.path().join("src/lib.rs"),
        "pub fn greet(name: &str) -> String { name.to_owned() }\n",
    )
    .expect("write source");
    fs::write(
        root.path().join("AGENTS.md"),
        "# Agent notes\n\nThis user-maintained text must remain.\n",
    )
    .expect("write agent guide");
    assert!(run_tmb(root.path(), &["init"]).status.success());
    assert!(run_tmb(
        root.path(),
        &[
            "note",
            "--goal",
            "Keep the guide synchronized",
            "--summary",
            "CLI integration test",
            "--next",
            "Run the second pack"
        ]
    )
    .status
    .success());

    for _ in 0..2 {
        let output = run_tmb(
            root.path(),
            &["pack", "--max-tokens", "1200", "--sync-docs"],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let guide = fs::read_to_string(root.path().join("AGENTS.md")).expect("read updated guide");
    assert!(guide.contains("This user-maintained text must remain."));
    assert_eq!(guide.matches("<!-- TMB:CONTEXT:START -->").count(), 1);
    assert_eq!(guide.matches("<!-- TMB:CONTEXT:END -->").count(), 1);
}

#[test]
fn audit_detects_sensitive_paths_unredacted_content_and_staged_tmb_state() {
    let root = tempfile::tempdir().expect("temporary repository");
    initialize_git(root.path());
    fs::write(root.path().join(".gitignore"), "/.tmb/\n").expect("write ignore");
    let sensitive_assignment = ["SECRET", "=", "never-read-this-value\n"].concat();
    fs::write(root.path().join(".env"), sensitive_assignment).expect("write sensitive file");
    let source_key = ["API_", "KEY"].concat();
    let secret_value = ["do-not-", "share-this-value"].concat();
    fs::write(
        root.path().join("app.py"),
        format!("{source_key}={secret_value}\n"),
    )
    .expect("write source");
    fs::create_dir(root.path().join(".tmb")).expect("create state");
    fs::write(root.path().join(".tmb/tracked.txt"), "state").expect("write tracked state");
    fs::write(root.path().join(".tmb/handoff.md"), "safe handoff").expect("write safe handoff");
    let stage = Command::new("git")
        .args(["add", "-f", ".tmb/tracked.txt"])
        .current_dir(root.path())
        .output()
        .expect("stage fixture state");
    assert!(stage.status.success());

    let failed = run_tmb(root.path(), &["audit"]);
    assert!(!failed.status.success());
    let report = String::from_utf8_lossy(&failed.stdout);
    assert!(report.contains(".env"));
    assert!(report.contains("app.py"));
    assert!(report.contains(".tmb/tracked.txt"));
    assert!(!report.contains(secret_value.as_str()));

    let unstage = Command::new("git")
        .args(["rm", "--cached", "-q", ".tmb/tracked.txt"])
        .current_dir(root.path())
        .output()
        .expect("unstage fixture state");
    assert!(unstage.status.success());
    fs::remove_file(root.path().join(".tmb/tracked.txt")).expect("remove tracked fixture");
    fs::remove_file(root.path().join(".env")).expect("remove sensitive fixture");
    fs::write(
        root.path().join("app.py"),
        "def greet(name):\n    return name\n",
    )
    .expect("replace safe source");

    let clean = run_tmb(root.path(), &["audit"]);
    assert!(
        clean.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&clean.stdout),
        String::from_utf8_lossy(&clean.stderr)
    );
    assert!(String::from_utf8_lossy(&clean.stdout).contains("Audit result: PASS"));
}

#[test]
fn audit_output_separates_token_matches_from_secret_like_assignments() {
    let root = tempfile::tempdir().expect("temporary repository");
    initialize_git(root.path());
    fs::write(root.path().join(".gitignore"), ".tmb/\n").expect("write ignore");

    let token = ["ghp_", "K7q2Vx9mP4dR8sN5wB3cH6jT1aZ0"].concat();
    fs::write(
        root.path().join("token.js"),
        format!("const credential = \"{token}\";\n"),
    )
    .expect("write known-token fixture");

    let assignment = ["API_", "KEY"].concat();
    let candidate = ["live-value-", "needs-review-123"].concat();
    fs::write(
        root.path().join("config.py"),
        format!("{assignment}=\"{candidate}\"\n"),
    )
    .expect("write assignment fixture");

    let placeholder = ["test-placeholder-", "value-123456"].concat();
    fs::write(
        root.path().join("example.env"),
        format!("{assignment}=\"{placeholder}\"\n"),
    )
    .expect("write placeholder fixture");

    let output = run_tmb(root.path(), &["audit"]);
    assert!(!output.status.success());
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(report.contains("High-confidence secret matches: 1"));
    assert!(report.contains("  token.js"));
    assert!(report.contains("Heuristic secret candidates (review; not confirmed): 1"));
    assert!(report.contains("  config.py"));
    assert!(!report.contains("example.env"));
    assert!(!report.contains(token.as_str()));
    assert!(!report.contains(candidate.as_str()));
    assert!(!report.contains(placeholder.as_str()));
}

#[cfg(target_os = "linux")]
#[test]
fn init_global_backups_and_updates_existing_vscode_and_codex_configs_once() {
    let home = tempfile::tempdir().expect("temporary home");
    let root = tempfile::tempdir().expect("temporary project");
    initialize_git(root.path());
    let vscode = home.path().join(".config/Code/User/mcp.json");
    fs::create_dir_all(vscode.parent().expect("VS Code config parent"))
        .expect("create VS Code config directory");
    fs::write(&vscode, r#"{"servers":{"other":{"command":"other"}}}"#)
        .expect("write VS Code config");
    let codex = home.path().join(".codex/config.toml");
    fs::create_dir_all(codex.parent().expect("Codex config parent"))
        .expect("create Codex config directory");
    fs::write(&codex, "model = \"local\"\n").expect("write Codex config");

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tmb"))
            .args(["init", "--global"])
            .current_dir(root.path())
            .env("HOME", home.path())
            .output()
            .expect("run global setup")
    };
    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let vscode_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&vscode).expect("read VS Code config"))
            .expect("parse VS Code config");
    assert_eq!(vscode_json["servers"]["tmb"]["args"][0], "serve");
    let codex_config = fs::read_to_string(&codex).expect("read Codex config");
    assert!(codex_config.contains("[mcp_servers.tmb]"));
    assert!(codex_config.contains("args = [\"serve\"]"));
    assert_eq!(
        fs::read_dir(vscode.parent().expect("VS Code config parent"))
            .expect("list VS Code config")
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".bak."))
            .count(),
        1
    );

    let second = run();
    assert!(second.status.success());
    assert_eq!(
        fs::read_dir(vscode.parent().expect("VS Code config parent"))
            .expect("list VS Code config")
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".bak."))
            .count(),
        1
    );
}
