use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ignore::{DirEntry, WalkBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tree_sitter::{Language, Node, Parser};

use crate::security::{is_sensitive_path, redact_secrets};

const MAX_FILE_BYTES: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Symbol {
    pub kind: String,
    pub name: String,
    pub signature: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileSummary {
    pub path: String,
    pub line_count: usize,
    pub symbols: Vec<Symbol>,
    pub fallback: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepositoryMap {
    pub files: Vec<FileSummary>,
    pub raw_chars: usize,
}

impl RepositoryMap {
    pub fn symbol_count(&self) -> usize {
        self.files.iter().map(|file| file.symbols.len()).sum()
    }
}

#[derive(Debug, Error)]
enum ScanError {
    #[error("repository root is not a directory: {0}")]
    InvalidRoot(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grammar {
    Rust,
    Python,
    JavaScript,
    Dart,
    TypeScript,
    Go,
    C,
    Cpp,
    Java,
}

pub fn scan_repository(root: &Path) -> Result<RepositoryMap> {
    if !root.is_dir() {
        return Err(ScanError::InvalidRoot(root.to_path_buf()).into());
    }

    let mut files = Vec::new();
    let mut raw_chars = 0usize;
    let mut builder = WalkBuilder::new(root);
    let root_for_filter = root.to_path_buf();
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(true)
        .filter_entry(move |entry| {
            !is_sensitive_entry(entry) && !is_vcs_directory(entry.path(), &root_for_filter)
        });

    for result in builder.build() {
        let entry = result.context("repository traversal failed")?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        let path = entry.path();
        if is_sensitive_path(path) {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if matches!(relative.as_str(), ".gitignore" | ".ignore") {
            continue;
        }
        let metadata = fs::metadata(path)
            .with_context(|| format!("reading metadata for {}", path.display()))?;
        if metadata.len() > MAX_FILE_BYTES {
            continue;
        }
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if bytes.contains(&0) {
            continue;
        }
        let source = String::from_utf8_lossy(&bytes).into_owned();
        raw_chars = raw_chars.saturating_add(source.chars().count());
        let summary = summarize_file(&relative, &source)?;
        files.push(summary);
    }

    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(RepositoryMap { files, raw_chars })
}

fn is_sensitive_entry(entry: &DirEntry) -> bool {
    is_sensitive_path(entry.path())
}

fn is_vcs_directory(path: &Path, root: &Path) -> bool {
    path.strip_prefix(root).ok().is_some_and(|relative| {
        relative
            .components()
            .any(|component| component.as_os_str() == ".git")
    })
}

fn summarize_file(path: &str, source: &str) -> Result<FileSummary> {
    let line_count = source.lines().count();
    if let Some((language, grammar)) = grammar_for_path(path) {
        let mut parser = Parser::new();
        if parser.set_language(&language).is_ok() {
            if let Some(tree) = parser.parse(source, None) {
                let mut symbols = Vec::new();
                collect_symbols(tree.root_node(), source, grammar, &mut symbols)?;
                let fallback = if symbols.is_empty() {
                    fallback_metadata(source)?
                } else {
                    Vec::new()
                };
                return Ok(FileSummary {
                    path: redact_secrets(path)?,
                    line_count,
                    symbols,
                    fallback,
                });
            }
        }
    }

    Ok(FileSummary {
        path: redact_secrets(path)?,
        line_count,
        symbols: Vec::new(),
        fallback: fallback_metadata(source)?,
    })
}

fn grammar_for_path(path: &str) -> Option<(Language, Grammar)> {
    let extension = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
    match extension.as_str() {
        "rs" => Some((tree_sitter_rust::LANGUAGE.into(), Grammar::Rust)),
        "py" | "pyi" => Some((tree_sitter_python::LANGUAGE.into(), Grammar::Python)),
        "js" | "jsx" | "mjs" | "cjs" => {
            Some((tree_sitter_javascript::LANGUAGE.into(), Grammar::JavaScript))
        }
        "dart" => Some((tree_sitter_dart::LANGUAGE.into(), Grammar::Dart)),
        "ts" => Some((
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Grammar::TypeScript,
        )),
        "tsx" => Some((
            tree_sitter_typescript::LANGUAGE_TSX.into(),
            Grammar::TypeScript,
        )),
        "go" => Some((tree_sitter_go::LANGUAGE.into(), Grammar::Go)),
        "c" | "h" => Some((tree_sitter_c::LANGUAGE.into(), Grammar::C)),
        "cpp" | "hpp" => Some((tree_sitter_cpp::LANGUAGE.into(), Grammar::Cpp)),
        "java" => Some((tree_sitter_java::LANGUAGE.into(), Grammar::Java)),
        _ => None,
    }
}

fn collect_symbols(
    node: Node<'_>,
    source: &str,
    grammar: Grammar,
    output: &mut Vec<Symbol>,
) -> Result<()> {
    let kind = node.kind();
    let is_function = is_function_kind(kind, grammar)
        || is_function_variable(node)
        || is_c_function_declaration(node, grammar);
    if is_import(kind) || is_function || is_type(kind) {
        let name = declaration_name(node, source);
        let signature = if is_import(kind) {
            source[node.byte_range()].trim().to_owned()
        } else {
            declaration_header(node, source, grammar)
        };
        let signature = redact_secrets(&signature)?;
        if !signature.is_empty() {
            output.push(Symbol {
                kind: symbol_kind(kind, is_function).to_owned(),
                name: redact_secrets(&name)?,
                signature,
                line: node.start_position().row + 1,
            });
        }
    }

    let body = node.child_by_field_name("body");
    let signature = node.child_by_field_name("signature");
    let value = node.child_by_field_name("value");
    for child in node.children(&mut node.walk()) {
        if is_function
            && [body, signature]
                .into_iter()
                .flatten()
                .any(|omitted| omitted.id() == child.id())
        {
            continue;
        }
        if is_function_variable(node) && value.is_some_and(|value| value.id() == child.id()) {
            continue;
        }
        collect_symbols(child, source, grammar, output)?;
    }
    Ok(())
}

fn is_function_variable(node: Node<'_>) -> bool {
    node.kind() == "variable_declarator"
        && node
            .child_by_field_name("value")
            .is_some_and(|value| matches!(value.kind(), "arrow_function" | "function_expression"))
}

fn is_c_function_declaration(node: Node<'_>, grammar: Grammar) -> bool {
    matches!(grammar, Grammar::C | Grammar::Cpp)
        && node.kind() == "declaration"
        && contains_node_kind(node, "function_declarator")
}

fn contains_node_kind(node: Node<'_>, expected: &str) -> bool {
    node.kind() == expected
        || node
            .children(&mut node.walk())
            .any(|child| contains_node_kind(child, expected))
}

fn declaration_name(node: Node<'_>, source: &str) -> String {
    node.child_by_field_name("name")
        .or_else(|| {
            node.child_by_field_name("signature")
                .and_then(descendant_name_field)
        })
        .map(|name| source[name.byte_range()].trim().to_owned())
        .filter(|name| !name.is_empty())
        .or_else(|| {
            node.child_by_field_name("declarator")
                .and_then(|declarator| declarator_name(declarator, source))
        })
        .unwrap_or_else(|| node.kind().to_owned())
}

fn descendant_name_field(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("name").or_else(|| {
        node.children(&mut node.walk())
            .find_map(descendant_name_field)
    })
}

fn declarator_name(node: Node<'_>, source: &str) -> Option<String> {
    if matches!(
        node.kind(),
        "identifier" | "field_identifier" | "type_identifier" | "operator_name"
    ) {
        return Some(source[node.byte_range()].trim().to_owned());
    }
    if node.kind() == "qualified_identifier" {
        return Some(source[node.byte_range()].trim().to_owned());
    }
    if let Some(declarator) = node.child_by_field_name("declarator") {
        return declarator_name(declarator, source);
    }
    None
}

fn is_import(kind: &str) -> bool {
    matches!(
        kind,
        "use_declaration"
            | "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "import_or_export"
            | "preproc_include"
    )
}

fn is_function_kind(kind: &str, grammar: Grammar) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_definition"
            | "method_declaration"
            | "function_signature_item"
            | "constructor_declaration"
            | "abstract_method"
    ) || (grammar == Grammar::TypeScript
        && matches!(kind, "method_signature" | "abstract_method_signature"))
        || (grammar == Grammar::Go && kind == "method_elem")
}

fn is_type(kind: &str) -> bool {
    matches!(
        kind,
        "struct_item"
            | "enum_item"
            | "trait_item"
            | "type_item"
            | "class_definition"
            | "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_alias_declaration"
            | "extension_declaration"
            | "mixin_declaration"
            | "type_spec"
            | "struct_specifier"
            | "class_specifier"
            | "type_definition"
            | "enum_specifier"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

fn symbol_kind(kind: &str, function: bool) -> &'static str {
    if is_import(kind) {
        "import"
    } else if function {
        "function"
    } else {
        "type"
    }
}

fn declaration_header(node: Node<'_>, source: &str, grammar: Grammar) -> String {
    let body = node
        .child_by_field_name("body")
        .or_else(|| {
            node.child_by_field_name("value")
                .and_then(|value| value.child_by_field_name("body"))
        })
        .or_else(|| {
            (0..node.child_count())
                .filter_map(|index| node.child(index))
                .find(|child| {
                    matches!(
                        child.kind(),
                        "block"
                            | "statement_block"
                            | "class_body"
                            | "interface_body"
                            | "enum_body"
                            | "field_declaration_list"
                    )
                })
        });
    let end = if grammar == Grammar::Go && node.kind() == "type_spec" {
        source[node.byte_range()]
            .find('{')
            .map_or(node.end_byte(), |offset| node.start_byte() + offset)
    } else {
        body.map_or(node.end_byte(), |body| body.start_byte())
    };
    source[node.start_byte()..end]
        .trim()
        .trim_end_matches(':')
        .trim()
        .to_owned()
}

fn fallback_metadata(source: &str) -> Result<Vec<String>> {
    let mut items = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        let is_heading = line.starts_with("# ");
        let is_export = trimmed.starts_with("export ")
            || trimmed.starts_with("module.exports")
            || trimmed.starts_with("exports.");
        if is_heading || is_export {
            items.push(redact_secrets(trimmed)?);
        }
        if items.len() >= 40 {
            break;
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::scan_repository;
    use std::fs;

    #[test]
    fn extracts_structural_symbols_without_function_bodies() {
        let root = tempfile::tempdir().expect("temporary directory");
        fs::write(
            root.path().join("lib.rs"),
            "use std::fmt;\npub struct User { name: String }\npub fn greet(name: &str) -> String { format!(\"hi {name}\") }\n",
        )
        .expect("write fixture");

        let map = scan_repository(root.path()).expect("scan succeeds");
        let symbols = &map.files[0].symbols;
        assert_eq!(symbols.len(), 3);
        assert!(symbols.iter().any(|symbol| symbol.name == "greet"));
        assert!(symbols.iter().any(|symbol| symbol.name == "User"));
        assert!(symbols.iter().any(|symbol| symbol.kind == "import"));
        let function = symbols
            .iter()
            .find(|symbol| symbol.name == "greet")
            .expect("function symbol");
        assert!(!function.signature.contains("format!"));
    }

    #[test]
    fn extracts_python_and_javascript_structure() {
        let root = tempfile::tempdir().expect("temporary directory");
        fs::write(
            root.path().join("module.py"),
            "import os\nclass Greeter:\n    def greet(self, name: str) -> str:\n        return name\n",
        )
        .expect("write Python fixture");
        fs::write(
            root.path().join("module.js"),
            "import { value } from './value.js';\nexport function greet(name) { return value + name; }\nconst multiply = (a, b) => { return a * b; };\nclass Widget { render() { return 'ui'; } }\n",
        )
        .expect("write JavaScript fixture");

        let map = scan_repository(root.path()).expect("scan succeeds");
        let python = map
            .files
            .iter()
            .find(|file| file.path == "module.py")
            .expect("Python file");
        assert!(python.symbols.iter().any(|symbol| symbol.name == "Greeter"));
        assert!(python.symbols.iter().any(|symbol| symbol.name == "greet"));
        assert!(python.symbols.iter().any(|symbol| symbol.kind == "import"));

        let javascript = map
            .files
            .iter()
            .find(|file| file.path == "module.js")
            .expect("JavaScript file");
        assert!(javascript
            .symbols
            .iter()
            .any(|symbol| symbol.name == "greet"));
        assert!(javascript
            .symbols
            .iter()
            .any(|symbol| symbol.name == "multiply" && symbol.kind == "function"));
        assert!(javascript
            .symbols
            .iter()
            .any(|symbol| symbol.name == "Widget"));
        assert!(javascript
            .symbols
            .iter()
            .any(|symbol| symbol.kind == "import"));
        assert!(javascript
            .symbols
            .iter()
            .all(|symbol| !symbol.signature.contains("return value")));
    }

    #[test]
    fn extracts_symbols_from_additional_tree_sitter_languages() {
        let root = tempfile::tempdir().expect("temporary directory");
        let fixtures = [
            (
                "module.dart",
                "import 'dart:math';\nclass Greeter { String greet(String name) { throw StateError('dart-body'); } }\nenum Status { idle, running }\nmixin Named {}\nextension StringLabel on String { bool get labelled => isNotEmpty; }\nint topLevel(int value) => value;\n",
            ),
            (
                "module.ts",
                "import { value } from './value';\nexport interface User { greet(name: string): string; }\nexport type UserId = string | number;\nexport enum Status { Active }\nexport class Greeter { greet(name: string): string { throw new Error('ts-body'); } }\nexport function topLevel(value: number): number { throw new Error('ts-body'); }\nconst make = (name: string) => name;\n",
            ),
            (
                "module.tsx",
                "import React from 'react';\nexport interface CardProps { title: string; }\nexport function Card(props: CardProps) { return <div>{props.title}</div>; }\n",
            ),
            (
                "module.go",
                "package app\nimport \"fmt\"\ntype User struct { Name string }\ntype Greeter interface { Greet(name string) string }\nfunc (u User) Greet(name string) string { return fmt.Sprintf(\"%s\", name) }\nfunc topLevel() {}\n",
            ),
            (
                "module.c",
                "#include <stddef.h>\nstruct User { int id; };\nenum Status { INACTIVE };\nint add(int left, int right);\nint run(void) { return add(1, 2); }\n",
            ),
            (
                "module.h",
                "#include <stddef.h>\nint header_add(int left, int right);\n",
            ),
            (
                "module.cpp",
                "#include <string>\nstruct Box { int value; };\n",
            ),
            (
                "module.hpp",
                "#include <string>\nclass Greeter { public: std::string greet(const std::string& name) { throw 1; } };\nint add(int left, int right);\n",
            ),
            (
                "Module.java",
                "package demo;\nimport java.util.List;\npublic interface Greeter { String greet(String name); }\npublic enum Status { ACTIVE }\npublic class Hello { public String greet(String name) { throw new RuntimeException(\"java-body\"); } }\n",
            ),
        ];
        for (path, source) in fixtures {
            fs::write(root.path().join(path), source).expect("write language fixture");
        }
        fs::write(
            root.path().join("notes.txt"),
            "# Fallback notes\nplain text\n",
        )
        .expect("write unsupported fixture");
        fs::write(
            root.path().join("notes.dart"),
            "# Dart file containing only notes\nplain text\n",
        )
        .expect("write non-code fixture with a supported extension");

        let map = scan_repository(root.path()).expect("all grammars scan successfully");
        for path in [
            "module.dart",
            "module.ts",
            "module.tsx",
            "module.go",
            "module.c",
            "module.h",
            "module.cpp",
            "module.hpp",
            "Module.java",
        ] {
            let file = map
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap_or_else(|| panic!("missing scanned file {path}"));
            assert!(!file.symbols.is_empty(), "no AST symbols for {path}");
        }

        let dart = map
            .files
            .iter()
            .find(|file| file.path == "module.dart")
            .expect("Dart file");
        assert!(dart.symbols.iter().any(|symbol| symbol.name == "Greeter"));
        assert!(dart.symbols.iter().any(|symbol| symbol.name == "greet"));
        assert!(dart.symbols.iter().any(|symbol| symbol.name == "Status"));
        assert!(dart.symbols.iter().any(|symbol| symbol.name == "Named"));
        assert!(dart.symbols.iter().any(|symbol| symbol.kind == "import"));

        let typescript = map
            .files
            .iter()
            .find(|file| file.path == "module.ts")
            .expect("TypeScript file");
        for name in ["User", "UserId", "Status", "Greeter", "topLevel", "make"] {
            assert!(
                typescript.symbols.iter().any(|symbol| symbol.name == name),
                "missing TypeScript symbol {name}"
            );
        }
        assert!(typescript
            .symbols
            .iter()
            .any(|symbol| symbol.kind == "import"));

        let tsx = map
            .files
            .iter()
            .find(|file| file.path == "module.tsx")
            .expect("TSX file");
        assert!(tsx.symbols.iter().any(|symbol| symbol.name == "Card"));
        assert!(tsx.symbols.iter().any(|symbol| symbol.name == "CardProps"));

        let go = map
            .files
            .iter()
            .find(|file| file.path == "module.go")
            .expect("Go file");
        for name in ["User", "Greeter", "Greet", "topLevel"] {
            assert!(
                go.symbols.iter().any(|symbol| symbol.name == name),
                "missing Go symbol {name}"
            );
        }
        assert!(go.symbols.iter().any(|symbol| symbol.kind == "import"));

        let c = map
            .files
            .iter()
            .find(|file| file.path == "module.c")
            .expect("C file");
        for name in ["User", "Status", "add", "run"] {
            assert!(
                c.symbols.iter().any(|symbol| symbol.name == name),
                "missing C symbol {name}"
            );
        }
        assert!(c.symbols.iter().any(|symbol| symbol.kind == "import"));

        let c_header = map
            .files
            .iter()
            .find(|file| file.path == "module.h")
            .expect("C header");
        assert!(c_header
            .symbols
            .iter()
            .any(|symbol| symbol.name == "header_add"));

        let cpp_source = map
            .files
            .iter()
            .find(|file| file.path == "module.cpp")
            .expect("C++ source");
        assert!(cpp_source.symbols.iter().any(|symbol| symbol.name == "Box"));

        let cpp = map
            .files
            .iter()
            .find(|file| file.path == "module.hpp")
            .expect("C++ file");
        for name in ["Greeter", "greet", "add"] {
            assert!(
                cpp.symbols.iter().any(|symbol| symbol.name == name),
                "missing C++ symbol {name}"
            );
        }
        assert!(cpp.symbols.iter().any(|symbol| symbol.kind == "import"));

        let java = map
            .files
            .iter()
            .find(|file| file.path == "Module.java")
            .expect("Java file");
        for name in ["Greeter", "greet", "Status", "Hello"] {
            assert!(
                java.symbols.iter().any(|symbol| symbol.name == name),
                "missing Java symbol {name}"
            );
        }
        assert!(java.symbols.iter().any(|symbol| symbol.kind == "import"));

        let body_markers = ["dart-body", "ts-body", "fmt.Sprintf", "java-body"];
        assert!(map
            .files
            .iter()
            .flat_map(|file| &file.symbols)
            .all(|symbol| body_markers
                .iter()
                .all(|marker| !symbol.signature.contains(marker))));

        let fallback = map
            .files
            .iter()
            .find(|file| file.path == "notes.txt")
            .expect("unsupported file");
        assert_eq!(fallback.line_count, 2);
        assert_eq!(fallback.fallback, ["# Fallback notes"]);
        assert!(fallback.symbols.is_empty());

        let non_code = map
            .files
            .iter()
            .find(|file| file.path == "notes.dart")
            .expect("non-code file with a supported extension");
        assert_eq!(non_code.line_count, 2);
        assert_eq!(non_code.fallback, ["# Dart file containing only notes"]);
        assert!(non_code.symbols.is_empty());
    }

    #[test]
    fn respects_gitignore_and_excludes_secrets() {
        let root = tempfile::tempdir().expect("temporary directory");
        let git_init = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(root.path())
            .status()
            .expect("git is installed for repository tests");
        assert!(git_init.success());
        fs::write(root.path().join(".gitignore"), "ignored.rs\n").expect("write ignore");
        fs::write(root.path().join("ignored.rs"), "fn hidden() {}").expect("write ignored file");
        let env_key = ["API_", "KEY"].concat();
        fs::write(
            root.path().join(".env"),
            format!("{env_key}={}", "not-for-context"),
        )
        .expect("write env");
        fs::write(root.path().join("README.md"), "# Safe heading").expect("write readme");

        let map = scan_repository(root.path()).expect("scan succeeds");
        assert_eq!(
            map.files.len(),
            1,
            "unexpected indexed files: {:?}",
            map.files.iter().map(|file| &file.path).collect::<Vec<_>>()
        );
        assert_eq!(map.files[0].path, "README.md");
        assert_eq!(map.files[0].fallback, ["# Safe heading"]);
    }
}
