use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::packer::render_repository_map;
use crate::security::redact_secrets;
use crate::state::StateStore;

const PROTOCOL_VERSION: &str = "2024-11-05";

pub async fn serve(root: &Path) -> Result<()> {
    let root = root
        .canonicalize()
        .context("resolving MCP server working directory")?;
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let mut output = tokio::io::stdout();

    while let Some(line) = input.next_line().await.context("reading MCP stdin")? {
        let response = dispatch_line(&line, &root);
        if let Some(response) = response {
            let mut serialized = serde_json::to_vec(&response)?;
            serialized.push(b'\n');
            output
                .write_all(&serialized)
                .await
                .context("writing MCP response to stdout")?;
            output.flush().await.context("flushing MCP stdout")?;
        }
    }
    Ok(())
}

fn dispatch_line(line: &str, root: &Path) -> Option<Value> {
    let request: Value = match serde_json::from_str(line) {
        Ok(request) => request,
        Err(error) => {
            return Some(error_response(
                Value::Null,
                -32700,
                &format!("Parse error: {error}"),
            ));
        }
    };
    let id = request.get("id").cloned();
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return id.map(|id| error_response(id, -32600, "Invalid Request"));
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return id.map(|id| error_response(id, -32600, "Invalid Request"));
    };

    if method.starts_with("notifications/") {
        return None;
    }
    let id = id?;

    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
    let result: Result<Value> = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL_VERSION);
            Ok(json!({
                "protocolVersion": if requested == PROTOCOL_VERSION { requested } else { PROTOCOL_VERSION },
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "tmb", "version": env!("CARGO_PKG_VERSION") }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools_list()),
        "tools/call" => match call_tool(&params, root) {
            Ok(result) => Ok(result),
            Err(error) => {
                let message = match redact_secrets(&format!("{error:#}")) {
                    Ok(message) => message,
                    Err(redaction_error) => {
                        format!("Tool failed; error sanitization also failed: {redaction_error}")
                    }
                };
                Ok(json!({
                    "content": [{ "type": "text", "text": message }],
                    "isError": true
                }))
            }
        },
        _ => return Some(error_response(id, -32601, "Method not found")),
    };

    match result {
        Ok(result) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
        Err(error) => Some(error_response(id, -32603, &format!("{error:#}"))),
    }
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "get_repo_map",
                "description": "Scan the current repository and return a compact, secret-redacted structural map within a token budget.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "max_tokens": { "type": "integer", "minimum": 1 } },
                    "additionalProperties": false
                }
            },
            {
                "name": "get_handoff_state",
                "description": "Return the saved goal, summary, next steps, active files, and recent git context.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            },
            {
                "name": "save_handoff_note",
                "description": "Save a secret-redacted session goal, summary, and next-step list locally.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "goal": { "type": "string" },
                        "summary": { "type": "string" },
                        "next_steps": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["goal", "summary", "next_steps"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn call_tool(params: &Value, root: &Path) -> Result<Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .context("tools/call requires a tool name")?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let text = match name {
        "get_repo_map" => {
            let max_tokens = match arguments.get("max_tokens") {
                None => 4000,
                Some(value) => value
                    .as_u64()
                    .context("max_tokens must be a positive integer")?
                    .try_into()
                    .context("max_tokens must fit this platform's usize")?,
            };
            if max_tokens == 0 {
                anyhow::bail!("max_tokens must be greater than zero");
            }
            render_repository_map(root, max_tokens)?
        }
        "get_handoff_state" => {
            let store = StateStore::open(root)?;
            serde_json::to_string_pretty(&store.load_handoff()?)?
        }
        "save_handoff_note" => {
            let goal = required_string(&arguments, "goal")?;
            let summary = required_string(&arguments, "summary")?;
            let next_steps = arguments
                .get("next_steps")
                .and_then(Value::as_array)
                .context("next_steps must be an array of strings")?
                .iter()
                .map(|step| {
                    step.as_str()
                        .map(str::to_owned)
                        .context("next_steps entries must be strings")
                })
                .collect::<Result<Vec<_>>>()?;
            let mut store = StateStore::open(root)?;
            store.save_note(goal, summary, &next_steps)?;
            "Handoff note saved locally.".to_owned()
        }
        _ => anyhow::bail!("unknown tool: {name}"),
    };

    let text = redact_secrets(&text)?;
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    }))
}

fn required_string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("{key} must be a string"))
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::dispatch_line;
    use serde_json::json;

    #[test]
    fn implements_initialize_tools_and_notifications() {
        let root = tempfile::tempdir().expect("temporary directory");
        let response = dispatch_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            root.path(),
        )
        .expect("initialize response");
        assert_eq!(response["result"]["serverInfo"]["name"], "tmb");

        let tools = dispatch_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            root.path(),
        )
        .expect("tools response");
        assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(3));
        assert!(dispatch_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            root.path(),
        )
        .is_none());
    }

    #[test]
    fn save_and_read_handoff_tool_calls() {
        let root = tempfile::tempdir().expect("temporary directory");
        let request = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "save_handoff_note",
                "arguments": {
                    "goal": "Finish MVP",
                    "summary": "Scanner is ready",
                    "next_steps": ["Run tests"]
                }
            }
        });
        let response = dispatch_line(&request.to_string(), root.path()).expect("tool response");
        assert_eq!(response["result"]["isError"], false);
        let read = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "get_handoff_state", "arguments": {} }
        });
        let response = dispatch_line(&read.to_string(), root.path()).expect("read response");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text");
        assert!(text.contains("Finish MVP"));
    }

    #[test]
    fn sanitizes_tool_errors_before_returning_them() {
        let root = tempfile::tempdir().expect("temporary directory");
        let secret = ["api_key=", "sensitive_value_123"].concat();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": secret, "arguments": {} }
        });
        let response = dispatch_line(&request.to_string(), root.path()).expect("tool response");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("tool error text");
        assert!(response["result"]["isError"].as_bool().unwrap_or(false));
        assert!(!text.contains("sensitive_value_123"));
        assert!(text.contains("[REDACTED]"));
    }
}
