//! End-to-end test for `foxguard lsp`: a stdio client opens a fixture, gets
//! diagnostics, applies the suppression quick fix, saves, and sees the
//! diagnostic go away.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Client {
    fn spawn() -> Self {
        // Cargo provides this compile-time test binary path; it is not user input.
        // foxguard: ignore[rs/no-command-injection]
        let mut child = Command::new(env!("CARGO_BIN_EXE_foxguard"))
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn foxguard lsp");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, message: &Value) {
        let body = serde_json::to_vec(message).expect("serialize");
        write!(self.stdin, "Content-Length: {}\r\n\r\n", body.len()).expect("write header");
        self.stdin.write_all(&body).expect("write body");
        self.stdin.flush().expect("flush");
    }

    fn receive(&mut self) -> Value {
        let mut length = None;
        loop {
            let mut line = String::new();
            assert!(
                self.stdout.read_line(&mut line).expect("read header") > 0,
                "server closed stdout"
            );
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("Content-Length:") {
                length = Some(value.trim().parse::<usize>().expect("length"));
            }
        }
        let mut body = vec![0; length.expect("Content-Length header")];
        self.stdout.read_exact(&mut body).expect("read body");
        serde_json::from_slice(&body).expect("json body")
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let message = self.receive();
            if message["id"] == id {
                return message;
            }
        }
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    fn next_diagnostics(&mut self) -> Value {
        loop {
            let message = self.receive();
            if message["method"] == "textDocument/publishDiagnostics" {
                return message["params"].clone();
            }
        }
    }
}

fn file_uri(path: &Path) -> String {
    format!("file://{}", path.to_string_lossy().replace(' ', "%20"))
}

#[test]
fn lsp_publishes_diagnostics_and_quick_fix_suppresses_them() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let file = workspace.path().join("my app.py");
    let source = "def run(cmd):\n    return eval(cmd)\n";
    std::fs::write(&file, source).expect("write fixture");
    let uri = file_uri(&file);

    let mut client = Client::spawn();
    let init = client.request(
        "initialize",
        json!({
            "processId": null,
            "rootUri": file_uri(workspace.path()),
            "capabilities": {},
            "initializationOptions": { "severity": "low" }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "foxguard");
    assert_eq!(init["result"]["capabilities"]["hoverProvider"], true);
    client.notify("initialized", json!({}));

    client.notify(
        "textDocument/didOpen",
        json!({ "textDocument": { "uri": uri, "languageId": "python", "version": 1, "text": source } }),
    );
    let published = client.next_diagnostics();
    assert_eq!(published["uri"], uri);
    let diagnostics = published["diagnostics"].as_array().expect("diagnostics");
    let eval = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "py/no-eval")
        .unwrap_or_else(|| panic!("no py/no-eval diagnostic in {published}"));
    assert_eq!(eval["source"], "foxguard");
    assert_eq!(eval["range"]["start"]["line"], 1);

    let hover = client.request(
        "textDocument/hover",
        json!({ "textDocument": { "uri": uri }, "position": eval["range"]["start"] }),
    );
    let hover_text = hover["result"]["contents"]["value"]
        .as_str()
        .expect("hover markdown");
    assert!(hover_text.contains("py/no-eval"), "{hover_text}");

    let actions = client.request(
        "textDocument/codeAction",
        json!({
            "textDocument": { "uri": uri },
            "range": eval["range"],
            "context": { "diagnostics": [eval] }
        }),
    );
    let action = actions["result"]
        .as_array()
        .expect("actions")
        .iter()
        .find(|action| {
            action["title"]
                .as_str()
                .is_some_and(|title| title.contains("py/no-eval"))
        })
        .unwrap_or_else(|| panic!("no suppress action in {actions}"))
        .clone();
    assert_eq!(action["kind"], "quickfix");
    let edit = &action["edit"]["changes"][uri.as_str()][0];
    assert_eq!(edit["range"]["start"], json!({ "line": 1, "character": 0 }));
    let new_text = edit["newText"].as_str().expect("new text");
    assert_eq!(new_text, "    # foxguard: ignore[py/no-eval]\n");

    // Apply the edit the way an editor would, save, and rescan.
    let mut lines: Vec<&str> = source.split_inclusive('\n').collect();
    lines.insert(1, new_text);
    std::fs::write(&file, lines.concat()).expect("write fixed file");
    client.notify(
        "textDocument/didSave",
        json!({ "textDocument": { "uri": uri } }),
    );
    let republished = client.next_diagnostics();
    assert!(
        !republished["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|diagnostic| diagnostic["code"] == "py/no-eval"),
        "suppression did not clear the finding: {republished}"
    );

    let shutdown = client.request("shutdown", Value::Null);
    assert_eq!(shutdown["result"], Value::Null);
    client.notify("exit", Value::Null);
    let status = client.child.wait().expect("wait for server");
    assert!(status.success(), "server exited with {status}");
}
