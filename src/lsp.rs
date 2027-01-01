//! A small Language Server Protocol server for editors.
//!
//! `foxguard lsp` speaks LSP over stdin/stdout. It maps the adapter contract
//! onto editor features:
//!
//! - open and save scan the file on disk and publish diagnostics (`scan-file`);
//! - a quick fix inserts an inline `foxguard: ignore[rule]` comment above the
//!   finding (`suppress`);
//! - hover over a finding explains it, including source and sink lines when
//!   the rule tracks dataflow (`explain`).
//!
//! The server never contacts the network. It is single-threaded: each save
//! runs one scan before the next message is read. Unsaved buffer edits are not
//! scanned; diagnostics refresh on the next save.

use crate::adapter::{
    execute_adapter_request, AdapterCommand, AdapterFindingRef, AdapterRequest,
    AdapterSuppressionKind,
};
use crate::{Finding, Severity};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

/// Largest message body the server accepts. LSP messages for a single file
/// are far smaller; this only stops a broken client from exhausting memory.
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

const SOURCE: &str = "foxguard";

/// Run the server on the process stdin/stdout. Returns the process exit code.
pub fn run_stdio() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    serve(&mut reader, &mut writer)
}

/// Run the server over any reader and writer. Returns `0` after a clean
/// `shutdown` + `exit`, and `1` when the stream ends or `exit` arrives without
/// `shutdown`, as the LSP specification asks.
pub fn serve<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> i32 {
    let mut server = Server::default();
    loop {
        let body = match read_message(reader) {
            Ok(Some(body)) => body,
            Ok(None) => return server.exit_code(),
            Err(error) => {
                eprintln!("foxguard lsp: {error}");
                return 1;
            }
        };
        let outgoing = match serde_json::from_slice::<Value>(&body) {
            Ok(message) => server.handle(&message),
            Err(error) => vec![error_response(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
            )],
        };
        for message in outgoing {
            if let Err(error) = write_message(writer, &message) {
                eprintln!("foxguard lsp: failed to write message: {error}");
                return 1;
            }
        }
        if server.exit_requested {
            return server.exit_code();
        }
    }
}

/// Read one `Content-Length` framed message. Returns `Ok(None)` at a clean end
/// of stream.
pub fn read_message<R: BufRead>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            if saw_header {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stream ended inside message headers",
                ));
            }
            return Ok(None);
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            if saw_header {
                break;
            }
            continue;
        }
        saw_header = true;
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let length = value.trim().parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                })?;
                content_length = Some(length);
            }
        }
    }
    let length = content_length
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("message of {length} bytes is over the {MAX_MESSAGE_BYTES} byte limit"),
        ));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Write one `Content-Length` framed message.
pub fn write_message<W: Write>(writer: &mut W, message: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(message).map_err(io::Error::other)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

#[derive(Default)]
struct Document {
    path: PathBuf,
    text: String,
    findings: Vec<Finding>,
}

struct Server {
    root: Option<String>,
    severity: Severity,
    config: Option<String>,
    documents: HashMap<String, Document>,
    shutdown: bool,
    exit_requested: bool,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            root: None,
            severity: Severity::Medium,
            config: None,
            documents: HashMap::new(),
            shutdown: false,
            exit_requested: false,
        }
    }
}

impl Server {
    fn exit_code(&self) -> i32 {
        if self.shutdown {
            0
        } else {
            1
        }
    }

    fn handle(&mut self, message: &Value) -> Vec<Value> {
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response to a request we never send, or junk: ignore it.
            return Vec::new();
        };
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        match message.get("id").cloned() {
            Some(id) => vec![self.handle_request(id, method, &params)],
            None => self.handle_notification(method, &params),
        }
    }

    fn handle_request(&mut self, id: Value, method: &str, params: &Value) -> Value {
        if self.shutdown && method != "shutdown" {
            return error_response(id, -32600, "server is shutting down");
        }
        match method {
            "initialize" => {
                self.initialize(params);
                result_response(id, initialize_result())
            }
            "shutdown" => {
                self.shutdown = true;
                result_response(id, Value::Null)
            }
            "textDocument/codeAction" => result_response(id, self.code_actions(params)),
            "textDocument/hover" => result_response(id, self.hover(params)),
            _ => error_response(id, -32601, &format!("method not found: {method}")),
        }
    }

    fn handle_notification(&mut self, method: &str, params: &Value) -> Vec<Value> {
        match method {
            "exit" => {
                self.exit_requested = true;
                Vec::new()
            }
            "textDocument/didOpen" | "textDocument/didSave" => {
                let Some(uri) = params["textDocument"]["uri"].as_str() else {
                    return Vec::new();
                };
                self.scan_document(uri)
            }
            "textDocument/didClose" => {
                let Some(uri) = params["textDocument"]["uri"].as_str() else {
                    return Vec::new();
                };
                if self.documents.remove(uri).is_some() {
                    vec![publish_diagnostics(uri, Vec::new())]
                } else {
                    Vec::new()
                }
            }
            // `initialized`, `$/cancelRequest`, `didChange` and anything else
            // need no reply.
            _ => Vec::new(),
        }
    }

    fn initialize(&mut self, params: &Value) {
        self.root = params["rootUri"]
            .as_str()
            .and_then(uri_to_path)
            .or_else(|| params["rootPath"].as_str().map(PathBuf::from))
            .map(|path| path.to_string_lossy().into_owned());
        let options = &params["initializationOptions"];
        if let Some(severity) = options
            .get("severity")
            .and_then(|value| serde_json::from_value::<Severity>(value.clone()).ok())
        {
            self.severity = severity;
        }
        if let Some(config) = options.get("config").and_then(Value::as_str) {
            self.config = Some(config.to_string());
        }
    }

    fn scan_document(&mut self, uri: &str) -> Vec<Value> {
        let Some(path) = uri_to_path(uri) else {
            // Untitled buffers and non-file schemes have nothing on disk.
            return Vec::new();
        };
        if !path.is_file() {
            // Keep earlier diagnostics: a missing file is not a clean scan.
            return Vec::new();
        }
        let mut request = AdapterRequest::new(AdapterCommand::ScanFile);
        request.path = Some(path.to_string_lossy().into_owned());
        request.workspace_root = self.root.clone();
        request.severity = Some(self.severity);
        request.config = self.config.clone();
        request.explain = true;
        let response = execute_adapter_request(request);
        if !response.ok {
            let error = response.error.unwrap_or_else(|| "scan failed".to_string());
            return vec![log_message(
                2,
                &format!("foxguard could not scan {}: {error}", path.display()),
            )];
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let diagnostics = response
            .findings
            .iter()
            .map(|finding| diagnostic(finding, &text))
            .collect();
        self.documents.insert(
            uri.to_string(),
            Document {
                path,
                text,
                findings: response.findings,
            },
        );
        vec![publish_diagnostics(uri, diagnostics)]
    }

    fn code_actions(&self, params: &Value) -> Value {
        let Some(uri) = params["textDocument"]["uri"].as_str() else {
            return json!([]);
        };
        let Some(document) = self.documents.get(uri) else {
            return json!([]);
        };
        let Some(range) = parse_range(&params["range"]) else {
            return json!([]);
        };

        let mut actions = Vec::new();
        let mut seen = Vec::<(String, usize)>::new();
        for finding in &document.findings {
            let finding_range = finding_range(finding, &document.text);
            if !ranges_overlap(finding_range, range) {
                continue;
            }
            let key = (finding.rule_id.clone(), finding.line);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            if let Some(action) = suppress_action(uri, document, finding) {
                actions.push(action);
            }
        }
        Value::Array(actions)
    }

    fn hover(&self, params: &Value) -> Value {
        let Some(uri) = params["textDocument"]["uri"].as_str() else {
            return Value::Null;
        };
        let Some(document) = self.documents.get(uri) else {
            return Value::Null;
        };
        let Some(position) = parse_position(&params["position"]) else {
            return Value::Null;
        };
        let matching: Vec<&Finding> = document
            .findings
            .iter()
            .filter(|finding| {
                let (start, end) = finding_range(finding, &document.text);
                start <= position && position <= end
            })
            .collect();
        if matching.is_empty() {
            return Value::Null;
        }
        let value = matching
            .iter()
            .map(|finding| explain_markdown(finding))
            .collect::<Vec<_>>()
            .join("\n\n---\n\n");
        json!({ "contents": { "kind": "markdown", "value": value } })
    }
}

type Position = (usize, usize);

fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "textDocumentSync": {
                "openClose": true,
                "change": 0,
                "save": { "includeText": false }
            },
            "codeActionProvider": { "codeActionKinds": ["quickfix"] },
            "hoverProvider": true
        },
        "serverInfo": { "name": "foxguard", "version": env!("CARGO_PKG_VERSION") }
    })
}

fn suppress_action(uri: &str, document: &Document, finding: &Finding) -> Option<Value> {
    let mut request = AdapterRequest::new(AdapterCommand::Suppress);
    request.finding = Some(AdapterFindingRef {
        rule_id: Some(finding.rule_id.clone()),
        file: Some(document.path.to_string_lossy().into_owned()),
        line: Some(finding.line),
        column: None,
    });
    request.suppression = Some(AdapterSuppressionKind::Inline);
    let snippet = execute_adapter_request(request).suppression?.snippet?;

    let line_index = finding.line.saturating_sub(1);
    let indent: String = document
        .text
        .lines()
        .nth(line_index)
        .unwrap_or("")
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let insert_at = json!({ "line": line_index, "character": 0 });
    Some(json!({
        "title": format!("Suppress {} on this line (foxguard)", finding.rule_id),
        "kind": "quickfix",
        "diagnostics": [diagnostic(finding, &document.text)],
        "edit": {
            "changes": {
                uri: [{
                    "range": { "start": insert_at, "end": insert_at },
                    "newText": format!("{indent}{snippet}\n")
                }]
            }
        }
    }))
}

fn diagnostic(finding: &Finding, text: &str) -> Value {
    let (start, end) = finding_range(finding, text);
    let severity = match finding.severity {
        Severity::Critical | Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
    };
    let message = match &finding.cwe {
        Some(cwe) => format!("{} ({cwe})", finding.description),
        None => finding.description.clone(),
    };
    json!({
        "range": range_json(start, end),
        "severity": severity,
        "code": finding.rule_id,
        "source": SOURCE,
        "message": message,
        "data": { "rule_id": finding.rule_id, "line": finding.line }
    })
}

fn explain_markdown(finding: &Finding) -> String {
    let mut out = format!(
        "**foxguard** `{}` ({})\n\n{}",
        finding.rule_id,
        severity_label(finding.severity),
        finding.description
    );
    if let Some(cwe) = &finding.cwe {
        out.push_str(&format!("\n\nWeakness: {cwe}"));
    }
    if let Some(line) = finding.source_line {
        let what = finding
            .source_description
            .as_deref()
            .unwrap_or("untrusted input");
        out.push_str(&format!("\n\nSource: {what} (line {line})"));
    }
    if let Some(line) = finding.sink_line {
        let what = finding.sink_description.as_deref().unwrap_or("sink");
        out.push_str(&format!("\n\nSink: {what} (line {line})"));
    }
    if let Some(fix) = &finding.fix_suggestion {
        out.push_str(&format!("\n\nFix: {fix}"));
    }
    out.push_str(&format!(
        "\n\nTo accept this finding, use the quick fix or add `foxguard: ignore[{}]` in a comment above the line.",
        finding.rule_id
    ));
    out
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// LSP range for a finding: 0-based lines, UTF-16 columns. foxguard reports
/// 1-based lines and 1-based byte columns.
fn finding_range(finding: &Finding, text: &str) -> (Position, Position) {
    let lines: Vec<&str> = text.lines().collect();
    let start_line = finding.line.saturating_sub(1);
    let start_char = utf16_column(lines.get(start_line).copied(), finding.column);
    let end_line = finding.end_line.max(finding.line).saturating_sub(1);
    let mut end_char = utf16_column(lines.get(end_line).copied(), finding.end_column);
    if (end_line, end_char) <= (start_line, start_char) {
        // No usable end: underline to the end of the start line.
        end_char = lines
            .get(start_line)
            .map(|line| line.encode_utf16().count())
            .unwrap_or(start_char + 1)
            .max(start_char + 1);
        return ((start_line, start_char), (start_line, end_char));
    }
    ((start_line, start_char), (end_line, end_char))
}

/// Convert a 1-based byte column on `line` to a 0-based UTF-16 offset.
fn utf16_column(line: Option<&str>, byte_column: usize) -> usize {
    let byte_offset = byte_column.saturating_sub(1);
    let Some(line) = line else {
        return byte_offset;
    };
    let mut clamped = byte_offset.min(line.len());
    while !line.is_char_boundary(clamped) {
        clamped -= 1;
    }
    line[..clamped].encode_utf16().count()
}

fn ranges_overlap(a: (Position, Position), b: (Position, Position)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn parse_position(value: &Value) -> Option<Position> {
    Some((
        value.get("line")?.as_u64()? as usize,
        value.get("character")?.as_u64()? as usize,
    ))
}

fn parse_range(value: &Value) -> Option<(Position, Position)> {
    Some((
        parse_position(value.get("start")?)?,
        parse_position(value.get("end")?)?,
    ))
}

fn range_json(start: Position, end: Position) -> Value {
    json!({
        "start": { "line": start.0, "character": start.1 },
        "end": { "line": end.0, "character": end.1 }
    })
}

fn publish_diagnostics(uri: &str, diagnostics: Vec<Value>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": { "uri": uri, "diagnostics": diagnostics }
    })
}

fn log_message(kind: u8, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "window/logMessage",
        "params": { "type": kind, "message": message }
    })
}

fn result_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Turn a `file:` URI into a local path. Other schemes return `None`.
pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    // Drop an authority such as `localhost`; the path starts at the next `/`.
    let path = &rest[rest.find('/')?..];
    let decoded = percent_decode(path)?;
    // `file:///C:/x` on Windows becomes `C:/x`.
    let bytes = decoded.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[2] == b':' && bytes[1].is_ascii_alphabetic() {
        return Some(PathBuf::from(&decoded[1..]));
    }
    Some(PathBuf::from(decoded))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = input.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        write_message(&mut out, value).expect("write frame");
        out
    }

    fn read_all(bytes: &[u8]) -> Vec<Value> {
        let mut reader = Cursor::new(bytes.to_vec());
        let mut messages = Vec::new();
        while let Some(body) = read_message(&mut reader).expect("read frame") {
            messages.push(serde_json::from_slice(&body).expect("json body"));
        }
        messages
    }

    #[test]
    fn framing_round_trips_and_ignores_extra_headers() {
        let message = json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} });
        let mut bytes = b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n".to_vec();
        bytes.extend(frame(&message));
        assert_eq!(read_all(&bytes), vec![message]);
    }

    #[test]
    fn framing_rejects_oversized_and_missing_length() {
        let mut reader = Cursor::new(b"Content-Length: 999999999999\r\n\r\n".to_vec());
        assert!(read_message(&mut reader).is_err());
        let mut reader = Cursor::new(b"X-Other: 1\r\n\r\n{}".to_vec());
        assert!(read_message(&mut reader).is_err());
    }

    #[test]
    fn uri_to_path_decodes_percent_escapes_and_windows_drives() {
        assert_eq!(
            uri_to_path("file:///tmp/my%20app/a.py"),
            Some(PathBuf::from("/tmp/my app/a.py"))
        );
        assert_eq!(
            uri_to_path("file://localhost/tmp/a.py"),
            Some(PathBuf::from("/tmp/a.py"))
        );
        assert_eq!(
            uri_to_path("file:///c%3A/src/a.py"),
            Some(PathBuf::from("c:/src/a.py"))
        );
        assert_eq!(uri_to_path("untitled:Untitled-1"), None);
        assert_eq!(uri_to_path("file:///bad%zz"), None);
    }

    #[test]
    fn byte_columns_become_utf16_offsets() {
        // "é" is 2 bytes in UTF-8 and 1 unit in UTF-16; "😀" is 4 and 2.
        let line = "é😀x";
        assert_eq!(utf16_column(Some(line), 1), 0);
        assert_eq!(utf16_column(Some(line), 3), 1);
        assert_eq!(utf16_column(Some(line), 7), 3);
        // A column inside a character snaps back to its start.
        assert_eq!(utf16_column(Some(line), 4), 1);
        assert_eq!(utf16_column(Some(line), 99), 4);
    }

    #[test]
    fn shutdown_then_exit_returns_zero_and_exit_alone_returns_one() {
        let mut input = frame(&json!({ "jsonrpc": "2.0", "id": 1, "method": "shutdown" }));
        input.extend(frame(&json!({ "jsonrpc": "2.0", "method": "exit" })));
        let mut output = Vec::new();
        assert_eq!(serve(&mut Cursor::new(input), &mut output), 0);
        assert_eq!(read_all(&output)[0]["result"], Value::Null);

        let input = frame(&json!({ "jsonrpc": "2.0", "method": "exit" }));
        assert_eq!(serve(&mut Cursor::new(input), &mut Vec::new()), 1);
    }

    #[test]
    fn unknown_requests_get_method_not_found_and_bad_json_a_parse_error() {
        let mut input = frame(&json!({ "jsonrpc": "2.0", "id": 7, "method": "nope" }));
        let body = b"{not json";
        input.extend(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        input.extend(body);
        let mut output = Vec::new();
        serve(&mut Cursor::new(input), &mut output);
        let messages = read_all(&output);
        assert_eq!(messages[0]["id"], 7);
        assert_eq!(messages[0]["error"]["code"], -32601);
        assert_eq!(messages[1]["error"]["code"], -32700);
    }

    #[test]
    fn initialize_reads_severity_and_config_options() {
        let mut server = Server::default();
        server.initialize(&json!({
            "rootUri": "file:///work",
            "initializationOptions": { "severity": "high", "config": "ci/.foxguard.yml" }
        }));
        assert_eq!(server.severity, Severity::High);
        assert_eq!(server.config.as_deref(), Some("ci/.foxguard.yml"));
        assert_eq!(server.root.as_deref(), Some("/work"));
    }
}
