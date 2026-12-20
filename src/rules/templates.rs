//! Server-side template rules: FreeMarker (`.ftl`, `.ftlh`, `.ftlx`) and JSP
//! (`.jsp`, `.jspf`, `.tag`).
//!
//! These rules are text-based. No template grammar is vendored, so each rule
//! tokenises the file itself (template comments are blanked first, so offsets
//! stay valid) and reasons about one expression at a time. Request-derived
//! data is recognised by name (`Request.x`, `param.x`, `request.getParameter`)
//! plus, for JSP scriptlets, local variables assigned from such a source. There
//! is no flow across includes, macros or custom tags; see
//! `docs/precision.md` for the full list of limits.

// The `re!` macro caches each regex in a function-local `static OnceLock`, so
// the loop lint is a false positive here.
#![allow(clippy::regex_creation_in_loops)]

use std::sync::OnceLock;

use regex::Regex;

use crate::rules::common::make_finding_from_offsets;
use crate::rules::{Rule, RuleRegistry};
use crate::{Finding, Language, Severity};

macro_rules! re {
    ($pat:expr) => {{
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new($pat).expect("valid template regex"))
    }};
}

// ─── Rule plumbing ──────────────────────────────────────────────────────────

struct Hit {
    start: usize,
    end: usize,
    confidence: Option<f32>,
}

impl Hit {
    fn new(start: usize, end: usize) -> Self {
        Hit {
            start,
            end,
            confidence: None,
        }
    }
}

struct TemplateRule {
    id: &'static str,
    severity: Severity,
    cwe: &'static str,
    description: &'static str,
    language: Language,
    scan: fn(&str) -> Vec<Hit>,
}

impl Rule for TemplateRule {
    fn id(&self) -> &str {
        self.id
    }
    fn severity(&self) -> Severity {
        self.severity
    }
    fn cwe(&self) -> Option<&str> {
        Some(self.cwe)
    }
    fn description(&self) -> &str {
        self.description
    }
    fn language(&self) -> Language {
        self.language
    }
    fn check(&self, source: &str, _tree: &tree_sitter::Tree) -> Vec<Finding> {
        (self.scan)(source)
            .into_iter()
            .map(|hit| {
                let mut f = make_finding_from_offsets(
                    self.id,
                    self.severity,
                    Some(self.cwe),
                    self.description,
                    source,
                    hit.start,
                    hit.end,
                );
                if let Some(c) = hit.confidence {
                    f.confidence = c;
                }
                f
            })
            .collect()
    }
}

pub fn register(registry: &mut RuleRegistry) {
    let rules = [
        TemplateRule {
            id: "ftl/no-esc-output",
            severity: Severity::High,
            cwe: "CWE-79",
            description: "FreeMarker output bypasses auto-escaping (?no_esc or <#noautoesc>) for a non-literal value",
            language: Language::Freemarker,
            scan: ftl_no_esc_output,
        },
        TemplateRule {
            id: "ftl/autoescape-disabled-request-output",
            severity: Severity::High,
            cwe: "CWE-79",
            description: "Request-derived value is printed in a FreeMarker context with auto-escaping off (plainText/undefined output format or auto_esc=false)",
            language: Language::Freemarker,
            scan: ftl_plain_request_output,
        },
        TemplateRule {
            id: "ftl/template-injection-eval",
            severity: Severity::Critical,
            cwe: "CWE-1336",
            description: "FreeMarker ?eval/?interpret on a non-literal string evaluates attacker-influenced template code",
            language: Language::Freemarker,
            scan: ftl_eval,
        },
        TemplateRule {
            id: "ftl/dangerous-new",
            severity: Severity::Critical,
            cwe: "CWE-94",
            description: "FreeMarker ?new instantiates Execute, ObjectConstructor or JythonRuntime, or a class chosen at run time",
            language: Language::Freemarker,
            scan: ftl_new,
        },
        TemplateRule {
            id: "ftl/dynamic-include",
            severity: Severity::High,
            cwe: "CWE-98",
            description: "FreeMarker <#include>/<#import> path is built from request data",
            language: Language::Freemarker,
            scan: ftl_include,
        },
        TemplateRule {
            id: "jsp/scriptlet-output-xss",
            severity: Severity::High,
            cwe: "CWE-79",
            description: "JSP scriptlet writes request data into the page without HTML encoding",
            language: Language::Jsp,
            scan: jsp_scriptlet_output,
        },
        TemplateRule {
            id: "jsp/el-output-xss",
            severity: Severity::High,
            cwe: "CWE-79",
            description: "JSP expression language prints request data without c:out or fn:escapeXml",
            language: Language::Jsp,
            scan: jsp_el_output,
        },
        TemplateRule {
            id: "jsp/dynamic-include",
            severity: Severity::High,
            cwe: "CWE-98",
            description: "JSP include/forward target is built from request data",
            language: Language::Jsp,
            scan: jsp_dynamic_include,
        },
        TemplateRule {
            id: "jsp/c-import-request",
            severity: Severity::High,
            cwe: "CWE-918",
            description: "c:import url is built from request data (SSRF / remote or local inclusion)",
            language: Language::Jsp,
            scan: jsp_c_import,
        },
        TemplateRule {
            id: "jsp/scriptlet-command-injection",
            severity: Severity::Critical,
            cwe: "CWE-78",
            description: "JSP scriptlet passes request data to Runtime.exec or ProcessBuilder",
            language: Language::Jsp,
            scan: jsp_command_injection,
        },
        TemplateRule {
            id: "jsp/scriptlet-sql-injection",
            severity: Severity::Critical,
            cwe: "CWE-89",
            description: "JSP scriptlet builds SQL from request data",
            language: Language::Jsp,
            scan: jsp_sql_injection,
        },
    ];
    for rule in rules {
        registry.register(Box::new(rule));
    }
}

// ─── Shared text helpers ────────────────────────────────────────────────────

/// Blank every `open ... close` region with spaces (newlines kept) so offsets
/// stay valid but commented-out code is invisible to the rules.
fn mask_comments(src: &str, open: &str, close: &str) -> String {
    let mut bytes = src.as_bytes().to_vec();
    let mut from = 0;
    while let Some(rel) = src[from..].find(open) {
        let start = from + rel;
        let end = src[start + open.len()..]
            .find(close)
            .map_or(src.len(), |r| start + open.len() + r + close.len());
        for b in &mut bytes[start..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
        from = end;
    }
    String::from_utf8(bytes).unwrap_or_else(|_| src.to_string())
}

/// Index just past the quoted string starting at `i` (which holds the quote).
fn skip_quoted(b: &[u8], i: usize) -> usize {
    let q = b[i];
    let mut j = i + 1;
    while j < b.len() {
        if b[j] == b'\\' {
            j += 2;
            continue;
        }
        if b[j] == q {
            return j + 1;
        }
        j += 1;
    }
    b.len()
}

/// Index just past the `${ ... }` / `#{ ... }` starting at `i`.
fn skip_braced(b: &[u8], i: usize) -> usize {
    let mut depth = 0usize;
    let mut j = i + 1; // at '{'
    while j < b.len() {
        match b[j] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j + 1;
                }
            }
            b'"' | b'\'' => {
                j = skip_quoted(b, j);
                continue;
            }
            _ => {}
        }
        j += 1;
    }
    b.len()
}

/// Index of the `)` matching the `(` at `open`, or `None`.
fn matching_paren(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = open;
    while j < b.len() {
        match b[j] {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(j);
                }
            }
            b'"' | b'\'' => {
                j = skip_quoted(b, j);
                continue;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Replace the characters inside double-quoted string literals with spaces.
fn blank_strings(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' {
            let end = skip_quoted(b, i);
            for c in out.iter_mut().take(end.saturating_sub(1)).skip(i + 1) {
                if *c != b'\n' {
                    *c = b' ';
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Replace every `<sanitizer>(...)` call matched by `re` with `0`. A call only
/// neutralises the value passed to it, so anything concatenated around it
/// stays visible to the source check.
fn strip_calls(expr: &str, re: &Regex) -> String {
    let mut cur = expr.to_string();
    loop {
        let Some(m) = re.find(&cur) else {
            return cur;
        };
        let open = m.end() - 1;
        let Some(close) = matching_paren(cur.as_bytes(), open) else {
            return cur;
        };
        cur.replace_range(m.start()..=close, "0");
    }
}

fn numeric_call_re() -> &'static Regex {
    re!(
        r"\b(?:Integer\.parseInt|Integer\.valueOf|Long\.parseLong|Long\.valueOf|Double\.parseDouble|Float\.parseFloat|Short\.parseShort|Boolean\.parseBoolean|UUID\.fromString)\s*\("
    )
}

fn html_call_re() -> &'static Regex {
    re!(
        r"(?:\bfn:escapeXml|\bescapeHtml\d?|\bescapeXml\d*|\bhtmlEscape|\bforHtml\w*|\bforXml\w*|\bencodeForHTML\w*|\bencodeForXML\w*|\bencodeForJavaScript|\bforJavaScript)\s*\("
    )
}

// ─── FreeMarker ─────────────────────────────────────────────────────────────

#[derive(Debug)]
enum FtlKind {
    /// `${...}` or `#{...}`; `inner` excludes the delimiters.
    Interp,
    /// `<#name ...>` or `<@...>`; `name` is lower-case without `<#`/`</#`.
    Directive { name: String, closing: bool },
}

struct FtlSpan {
    kind: FtlKind,
    start: usize,
    end: usize,
    inner_start: usize,
    inner_end: usize,
}

fn ftl_spans(text: &str) -> Vec<FtlSpan> {
    let b = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if (c == b'$' || c == b'#') && b.get(i + 1) == Some(&b'{') {
            let end = skip_braced(b, i + 1);
            spans.push(FtlSpan {
                kind: FtlKind::Interp,
                start: i,
                end,
                inner_start: i + 2,
                inner_end: end.saturating_sub(1).max(i + 2),
            });
            i = end;
            continue;
        }
        if c == b'<' {
            let closing = b.get(i + 1) == Some(&b'/');
            let marker = if closing { i + 2 } else { i + 1 };
            if matches!(b.get(marker), Some(b'#') | Some(b'@')) {
                // Tag end: first '>' outside quotes, parentheses and `${}`.
                let mut j = marker + 1;
                let mut paren = 0usize;
                while j < b.len() {
                    match b[j] {
                        b'"' | b'\'' => {
                            j = skip_quoted(b, j);
                            continue;
                        }
                        b'$' | b'#' if b.get(j + 1) == Some(&b'{') => {
                            j = skip_braced(b, j + 1);
                            continue;
                        }
                        b'(' => paren += 1,
                        b')' => paren = paren.saturating_sub(1),
                        b'>' if paren == 0 => break,
                        _ => {}
                    }
                    j += 1;
                }
                let end = (j + 1).min(b.len());
                let name_start = marker + 1;
                let mut ne = name_start;
                while ne < end && (is_ident_byte(b[ne]) || b[ne] == b'.' || b[ne] == b'_') {
                    ne += 1;
                }
                let prefix = if b[marker] == b'@' { "@" } else { "" };
                spans.push(FtlSpan {
                    kind: FtlKind::Directive {
                        name: format!("{prefix}{}", text[name_start..ne].to_ascii_lowercase()),
                        closing,
                    },
                    start: i,
                    end,
                    inner_start: ne,
                    inner_end: end.saturating_sub(1).max(ne),
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
    spans
}

/// True when `expr` is a single literal with no interpolation: a quoted
/// string without `${`/`#{`, or a number.
fn is_ftl_literal(expr: &str) -> bool {
    let e = expr.trim();
    let e = e
        .strip_prefix('r')
        .filter(|r| r.starts_with(['"', '\'']))
        .unwrap_or(e);
    if e.len() >= 2 {
        let first = e.as_bytes()[0];
        if (first == b'"' || first == b'\'') && skip_quoted(e.as_bytes(), 0) == e.len() {
            return !e.contains("${") && !e.contains("#{");
        }
    }
    !e.is_empty() && e.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn ftl_tail_escaped(operand: &str) -> bool {
    re!(r"\?\s*(?:html|xhtml|xml|esc|url|url_path)\s*(?:\([^()]*\))?\s*$")
        .is_match(operand.trim_end())
}

/// Request-derived data in a FreeMarker expression.
fn ftl_request_derived(expr: &str) -> bool {
    re!(
        r"(?:^|[^\w.$])(?:Request|RequestParameters|Parameters|request|param|params|requestScope|req)\b|\.getParameter\s*\(|springMacroRequestContext\s*\.\s*(?:requestUri|queryString|getQueryString|getRequestUri)"
    )
    .is_match(expr)
}

#[derive(Clone, Copy, PartialEq)]
enum EscCtx {
    Esc,
    NoEsc,
    Plain,
}

/// Auto-escaping context of the file before any block directive.
fn ftl_file_ctx(text: &str) -> EscCtx {
    if let Some(m) = re!(r"(?is)<#ftl\b([^>]*)>").captures(text) {
        let attrs = &m[1];
        if re!(r#"(?i)output_format\s*=\s*["'](?:plainText|undefined)["']"#).is_match(attrs)
            || re!(r"(?i)auto_esc\s*=\s*false\b").is_match(attrs)
        {
            return EscCtx::Plain;
        }
    }
    EscCtx::Esc
}

/// One printed `${...}` with its effective escaping context.
struct FtlOutput {
    start: usize,
    end: usize,
    operand: String,
    has_no_esc: bool,
    ctx: EscCtx,
}

fn ftl_outputs(text: &str) -> Vec<FtlOutput> {
    let mut stack = vec![ftl_file_ctx(text)];
    let mut out = Vec::new();
    for span in ftl_spans(text) {
        match &span.kind {
            FtlKind::Directive { name, closing } => {
                if *closing {
                    if matches!(
                        name.as_str(),
                        "noautoesc" | "autoesc" | "outputformat" | "escape" | "noescape"
                    ) && stack.len() > 1
                    {
                        stack.pop();
                    }
                    continue;
                }
                let args = &text[span.inner_start..span.inner_end];
                let self_closing = args.trim_end().ends_with('/');
                let pushed = match name.as_str() {
                    "noautoesc" | "noescape" => Some(EscCtx::NoEsc),
                    "autoesc" | "escape" => Some(EscCtx::Esc),
                    "outputformat" => {
                        if re!(r#"(?i)^\s*["'](?:plainText|undefined)["']"#).is_match(args) {
                            Some(EscCtx::Plain)
                        } else {
                            Some(EscCtx::Esc)
                        }
                    }
                    _ => None,
                };
                if let (Some(ctx), false) = (pushed, self_closing) {
                    stack.push(ctx);
                }
            }
            FtlKind::Interp => {
                if !text[span.start..].starts_with("${") {
                    continue;
                }
                let inner = &text[span.inner_start..span.inner_end];
                let trimmed = inner.trim();
                let (operand, has_no_esc) = match re!(r"\?\s*no_esc\s*$").find(trimmed) {
                    Some(m) => (trimmed[..m.start()].to_string(), true),
                    None => (trimmed.to_string(), false),
                };
                out.push(FtlOutput {
                    start: span.start,
                    end: span.end,
                    operand,
                    has_no_esc,
                    ctx: *stack.last().unwrap_or(&EscCtx::Esc),
                });
            }
        }
    }
    out
}

fn ftl_no_esc_output(src: &str) -> Vec<Hit> {
    let text = mask_comments(src, "<#--", "-->");
    ftl_outputs(&text)
        .into_iter()
        .filter(|o| {
            (o.has_no_esc || o.ctx == EscCtx::NoEsc)
                && !is_ftl_literal(&o.operand)
                && !ftl_tail_escaped(&o.operand)
        })
        .map(|o| Hit::new(o.start, o.end))
        .collect()
}

fn ftl_plain_request_output(src: &str) -> Vec<Hit> {
    let text = mask_comments(src, "<#--", "-->");
    ftl_outputs(&text)
        .into_iter()
        .filter(|o| {
            o.ctx == EscCtx::Plain
                && !o.has_no_esc
                && ftl_request_derived(&o.operand)
                && !ftl_tail_escaped(&o.operand)
        })
        .map(|o| Hit::new(o.start, o.end))
        .collect()
}

/// For `?builtin` at `q` (the `?` offset) inside `code`, return the literal
/// operand directly before it when that operand is a plain quoted string.
fn operand_literal_before(code: &str, q: usize) -> Option<String> {
    let b = code.as_bytes();
    let mut e = q;
    while e > 0 && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    if e == 0 || !matches!(b[e - 1], b'"' | b'\'') {
        return None;
    }
    let quote = b[e - 1];
    let mut s = e - 1;
    while s > 0 {
        s -= 1;
        if b[s] == quote && (s == 0 || b[s - 1] != b'\\') {
            return Some(code[s..e].to_string());
        }
    }
    None
}

fn ftl_builtin_hits(src: &str, builtin: &Regex, dangerous: fn(&str) -> bool) -> Vec<Hit> {
    let text = mask_comments(src, "<#--", "-->");
    let mut hits = Vec::new();
    for span in ftl_spans(&text) {
        let code = &text[span.inner_start..span.inner_end];
        for m in builtin.find_iter(code) {
            let flagged = match operand_literal_before(code, m.start()) {
                // A literal is only a finding when it interpolates, or names a
                // class on the dangerous list.
                Some(lit) => dangerous(&lit),
                None => true,
            };
            if flagged {
                let base = span.inner_start;
                hits.push(Hit::new(base + m.start(), base + m.end()));
            }
        }
    }
    hits
}

fn ftl_eval(src: &str) -> Vec<Hit> {
    ftl_builtin_hits(src, re!(r"\?\s*(?:eval|interpret)\b"), |lit| {
        lit.contains("${") || lit.contains("#{")
    })
}

fn ftl_new(src: &str) -> Vec<Hit> {
    ftl_builtin_hits(src, re!(r"\?\s*new\b"), |lit| {
        lit.contains("${")
            || lit.contains("#{")
            || re!(r"freemarker\.template\.utility\.(?:Execute|ObjectConstructor|JythonRuntime)\b")
                .is_match(lit)
    })
}

fn ftl_include(src: &str) -> Vec<Hit> {
    let text = mask_comments(src, "<#--", "-->");
    let mut hits = Vec::new();
    for span in ftl_spans(&text) {
        let FtlKind::Directive {
            name,
            closing: false,
        } = &span.kind
        else {
            continue;
        };
        if name != "include" && name != "import" {
            continue;
        }
        let args = text[span.inner_start..span.inner_end].trim_start();
        // A leading plain literal is a fixed path; options after it do not
        // select the template.
        let path_end = if args.starts_with(['"', '\'']) {
            skip_quoted(args.as_bytes(), 0)
        } else {
            args.find(char::is_whitespace).unwrap_or(args.len())
        };
        let path = &args[..path_end];
        if is_ftl_literal(path) {
            continue;
        }
        if ftl_request_derived(path) {
            hits.push(Hit::new(span.start, span.end));
        }
    }
    hits
}

// ─── JSP ────────────────────────────────────────────────────────────────────

enum JspKind {
    /// `<% %>` (code) or `<%! %>` (declaration) or `<%= %>` (expression).
    Scriptlet { expression: bool },
    /// `<prefix:name ...>` custom/standard tag, opening or self-closing.
    Tag { name: String },
    /// `${...}` in template text (outside scriptlets and prefixed tags).
    El,
}

struct JspToken {
    kind: JspKind,
    start: usize,
    end: usize,
    inner_start: usize,
    inner_end: usize,
}

fn jsp_tokens(text: &str) -> Vec<JspToken> {
    let b = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' && b.get(i + 1) == Some(&b'%') {
            let marker = b.get(i + 2).copied();
            let directive = marker == Some(b'@');
            let mut j = i + 2;
            while j < b.len() {
                if directive && matches!(b[j], b'"' | b'\'') {
                    // Directive attribute values may embed `<%= ... %>`.
                    let q = b[j];
                    j += 1;
                    while j < b.len() && b[j] != q {
                        if b[j] == b'<' && b.get(j + 1) == Some(&b'%') {
                            j = text[j..].find("%>").map_or(b.len(), |r| j + r + 2);
                        } else {
                            j += 1;
                        }
                    }
                    j += 1;
                    continue;
                }
                if b[j] == b'%' && b.get(j + 1) == Some(&b'>') {
                    break;
                }
                j += 1;
            }
            let end = (j + 2).min(b.len());
            let skip = if matches!(marker, Some(b'@') | Some(b'=') | Some(b'!')) {
                3
            } else {
                2
            };
            let inner_start = (i + skip).min(end);
            let inner_end = j.min(b.len()).max(inner_start);
            if !directive {
                toks.push(JspToken {
                    kind: JspKind::Scriptlet {
                        expression: marker == Some(b'='),
                    },
                    start: i,
                    end,
                    inner_start,
                    inner_end,
                });
            } else {
                toks.push(JspToken {
                    kind: JspKind::Tag {
                        name: "%@".to_string(),
                    },
                    start: i,
                    end,
                    inner_start,
                    inner_end,
                });
            }
            i = end;
            continue;
        }
        if b[i] == b'<'
            && b.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic())
            && re!(r"^<[A-Za-z]\w*:\w").is_match(&text[i..])
        {
            let mut j = i + 1;
            while j < b.len() {
                match b[j] {
                    b'"' | b'\'' => {
                        let q = b[j];
                        j += 1;
                        while j < b.len() && b[j] != q {
                            if b[j] == b'<' && b.get(j + 1) == Some(&b'%') {
                                j = text[j..].find("%>").map_or(b.len(), |r| j + r + 2);
                            } else if (b[j] == b'$' || b[j] == b'#') && b.get(j + 1) == Some(&b'{')
                            {
                                j = skip_braced(b, j + 1);
                            } else {
                                j += 1;
                            }
                        }
                        j += 1;
                        continue;
                    }
                    b'>' => break,
                    _ => {}
                }
                j += 1;
            }
            let end = (j + 1).min(b.len());
            let mut ne = i + 1;
            while ne < end && (is_ident_byte(b[ne]) || b[ne] == b':' || b[ne] == b'-') {
                ne += 1;
            }
            toks.push(JspToken {
                kind: JspKind::Tag {
                    name: text[i + 1..ne].to_string(),
                },
                start: i,
                end,
                inner_start: ne,
                inner_end: end.saturating_sub(1).max(ne),
            });
            i = end;
            continue;
        }
        if (b[i] == b'$' || b[i] == b'#')
            && b.get(i + 1) == Some(&b'{')
            && (i == 0 || b[i - 1] != b'\\')
        {
            let end = skip_braced(b, i + 1);
            if b[i] == b'$' {
                toks.push(JspToken {
                    kind: JspKind::El,
                    start: i,
                    end,
                    inner_start: i + 2,
                    inner_end: end.saturating_sub(1).max(i + 2),
                });
            }
            i = end;
            continue;
        }
        i += 1;
    }
    toks
}

/// `(name, value, absolute offset of value)` for each attribute in `text`,
/// treating `<% %>` and `${}` inside values as opaque.
fn parse_attrs(text: &str, base: usize) -> Vec<(String, String, usize)> {
    let b = text.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/' || b[i] == b'%') {
            i += 1;
        }
        let ns = i;
        while i < b.len() && (is_ident_byte(b[i]) || matches!(b[i], b':' | b'-' | b'.')) {
            i += 1;
        }
        if i == ns {
            i += 1;
            continue;
        }
        let name = text[ns..i].to_string();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if matches!(b[i], b'"' | b'\'') {
            let q = b[i];
            let vs = i + 1;
            let mut j = vs;
            while j < b.len() && b[j] != q {
                if b[j] == b'<' && b.get(j + 1) == Some(&b'%') {
                    j = text[j..].find("%>").map_or(b.len(), |r| j + r + 2);
                } else if (b[j] == b'$' || b[j] == b'#') && b.get(j + 1) == Some(&b'{') {
                    j = skip_braced(b, j + 1);
                } else {
                    j += 1;
                }
            }
            attrs.push((name, text[vs..j.min(b.len())].to_string(), base + vs));
            i = j + 1;
        } else {
            let vs = i;
            while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                i += 1;
            }
            attrs.push((name, text[vs..i].to_string(), base + vs));
        }
    }
    attrs
}

struct JspFile {
    text: String,
    tokens: Vec<JspToken>,
    /// Local Java variables assigned from request data (flow-insensitive).
    tainted: Vec<String>,
    el_ignored: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Ctx {
    /// HTML output: HTML encoders and numeric parsing neutralise the value.
    Html,
    /// SQL, command, path: only numeric parsing neutralises the value.
    Other,
}

const JAVA_SOURCE_RE: &str = r"\b(?:request|req|httpRequest|httpServletRequest)\s*\.\s*(?:getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders|getQueryString|getRequestURI|getRequestURL|getPathInfo|getPathTranslated|getServletPath|getCookies|getInputStream|getReader|getRemoteHost)\b";

fn java_expr_request_derived(expr: &str, ctx: Ctx, tainted: &[String]) -> bool {
    let blanked = blank_strings(expr);
    let mut e = strip_calls(&blanked, numeric_call_re());
    if ctx == Ctx::Html {
        e = strip_calls(&e, html_call_re());
    }
    if re!(JAVA_SOURCE_RE).is_match(&e) {
        return true;
    }
    let b = e.as_bytes();
    re!(r"[A-Za-z_]\w*").find_iter(&e).any(|m| {
        let prev_dot = e[..m.start()]
            .trim_end()
            .as_bytes()
            .last()
            .is_some_and(|c| *c == b'.');
        let after = b.get(m.end()).copied();
        !prev_dot && after != Some(b'(') && tainted.iter().any(|t| t == m.as_str())
    })
}

fn el_source_strong(expr: &str) -> bool {
    re!(
        r"(?:^|[^\w.$])(?:param|paramValues|header|headerValues|cookie)\s*(?:\.|\[)|pageContext\s*\.\s*request\s*\.\s*(?:queryString|requestURI|requestURL|pathInfo|pathTranslated|servletPath|parameterMap|getParameter\w*|getQueryString|getHeader\w*|getRequestURI|getRequestURL|getPathInfo|getServletPath|getCookies)\b"
    )
    .is_match(expr)
}

fn el_source_weak(expr: &str) -> bool {
    re!(r"(?:^|[^\w.$])requestScope\s*(?:\.|\[)").is_match(expr)
}

/// Request-derived data in a JSP attribute value, which may mix literal text,
/// `${}` expressions and `<%= %>` scriptlet expressions.
fn attr_request_derived(value: &str, ctx: Ctx, tainted: &[String]) -> bool {
    let b = value.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && b.get(i + 1) == Some(&b'{') {
            let end = skip_braced(b, i + 1);
            let inner = &value[i + 2..end.saturating_sub(1).max(i + 2)];
            let mut e = inner.to_string();
            if ctx == Ctx::Html {
                e = strip_calls(&e, html_call_re());
            }
            e = strip_calls(&e, re!(r"\bfn:(?:length|toUpperCase|toLowerCase)\s*\("));
            if el_source_strong(&e) || el_source_weak(&e) {
                return true;
            }
            i = end;
        } else if b[i] == b'<' && b.get(i + 1) == Some(&b'%') {
            let end = value[i..].find("%>").map_or(b.len(), |r| i + r + 2);
            let inner = value[i..end]
                .trim_start_matches("<%=")
                .trim_end_matches("%>");
            if java_expr_request_derived(inner, ctx, tainted) {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

fn jsp_parse(src: &str) -> JspFile {
    let text = mask_comments(src, "<%--", "--%>");
    let tokens = jsp_tokens(&text);
    let el_ignored = tokens.iter().any(|t| {
        matches!(&t.kind, JspKind::Tag { name } if name == "%@")
            && re!(r#"(?i)isELIgnored\s*=\s*["']true["']"#)
                .is_match(&text[t.inner_start..t.inner_end])
    });

    // Flow-insensitive taint over scriptlet assignments, a few passes deep.
    let code: String = tokens
        .iter()
        .filter(|t| matches!(t.kind, JspKind::Scriptlet { .. }))
        .map(|t| text[t.inner_start..t.inner_end].to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let mut tainted: Vec<String> = Vec::new();
    for _ in 0..3 {
        let mut grew = false;
        for cap in re!(r"\b(\w+)\s*=\s*([^;=][^;]*);").captures_iter(&code) {
            let name = cap[1].to_string();
            if tainted.contains(&name) {
                continue;
            }
            if java_expr_request_derived(&cap[2], Ctx::Html, &tainted) {
                tainted.push(name);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    JspFile {
        text,
        tokens,
        tainted,
        el_ignored,
    }
}

/// Method-call sinks inside scriptlet code: returns `(start, end, args)`.
fn call_sites<'a>(code: &'a str, re: &Regex) -> Vec<(usize, usize, &'a str)> {
    let mut out = Vec::new();
    for m in re.find_iter(code) {
        let open = m.end() - 1;
        if let Some(close) = matching_paren(code.as_bytes(), open) {
            out.push((m.start(), close + 1, &code[open + 1..close]));
        }
    }
    out
}

fn jsp_scriptlet_output(src: &str) -> Vec<Hit> {
    let f = jsp_parse(src);
    let mut hits = Vec::new();
    for t in &f.tokens {
        let JspKind::Scriptlet { expression } = t.kind else {
            continue;
        };
        let code = &f.text[t.inner_start..t.inner_end];
        if expression {
            if java_expr_request_derived(code, Ctx::Html, &f.tainted) {
                hits.push(Hit::new(t.start, t.end));
            }
            continue;
        }
        let sinks = re!(
            r"(?:\bout|getWriter\s*\(\s*\))\s*\.\s*(?:print|println|write|append|printf|format)\s*\("
        );
        for (s, e, args) in call_sites(code, sinks) {
            if java_expr_request_derived(args, Ctx::Html, &f.tainted) {
                hits.push(Hit::new(t.inner_start + s, t.inner_start + e));
            }
        }
    }
    hits
}

fn jsp_el_output(src: &str) -> Vec<Hit> {
    let f = jsp_parse(src);
    if f.el_ignored {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for t in &f.tokens {
        match &t.kind {
            JspKind::El => {
                let inner = strip_calls(&f.text[t.inner_start..t.inner_end], html_call_re());
                if el_source_strong(&inner) {
                    hits.push(Hit::new(t.start, t.end));
                } else if el_source_weak(&inner) {
                    hits.push(Hit {
                        start: t.start,
                        end: t.end,
                        confidence: Some(0.6),
                    });
                }
            }
            JspKind::Tag { name } if name == "c:out" => {
                let attrs = parse_attrs(&f.text[t.inner_start..t.inner_end], t.inner_start);
                let escape_off = attrs.iter().any(|(n, v, _)| {
                    n == "escapeXml" && re!(r"(?i)^\s*(?:false|\$\{\s*false\s*\})\s*$").is_match(v)
                });
                if !escape_off {
                    continue;
                }
                if attrs
                    .iter()
                    .any(|(n, v, _)| n == "value" && attr_request_derived(v, Ctx::Html, &f.tainted))
                {
                    hits.push(Hit::new(t.start, t.end));
                }
            }
            _ => {}
        }
    }
    hits
}

fn jsp_dynamic_include(src: &str) -> Vec<Hit> {
    let f = jsp_parse(src);
    let mut hits = Vec::new();
    for t in &f.tokens {
        match &t.kind {
            JspKind::Tag { name } if name == "%@" => {
                let body = &f.text[t.inner_start..t.inner_end];
                if !re!(r"^\s*include\b").is_match(body) {
                    continue;
                }
                if parse_attrs(body, t.inner_start)
                    .iter()
                    .any(|(n, v, _)| n == "file" && attr_request_derived(v, Ctx::Other, &f.tainted))
                {
                    hits.push(Hit::new(t.start, t.end));
                }
            }
            JspKind::Tag { name } if name == "jsp:include" || name == "jsp:forward" => {
                if parse_attrs(&f.text[t.inner_start..t.inner_end], t.inner_start)
                    .iter()
                    .any(|(n, v, _)| n == "page" && attr_request_derived(v, Ctx::Other, &f.tainted))
                {
                    hits.push(Hit::new(t.start, t.end));
                }
            }
            JspKind::Scriptlet { .. } => {
                let code = &f.text[t.inner_start..t.inner_end];
                for (s, e, args) in call_sites(code, re!(r"\bgetRequestDispatcher\s*\(")) {
                    if java_expr_request_derived(args, Ctx::Other, &f.tainted) {
                        hits.push(Hit::new(t.inner_start + s, t.inner_start + e));
                    }
                }
            }
            _ => {}
        }
    }
    hits
}

fn jsp_c_import(src: &str) -> Vec<Hit> {
    let f = jsp_parse(src);
    let mut hits = Vec::new();
    for t in &f.tokens {
        let JspKind::Tag { name } = &t.kind else {
            continue;
        };
        if name != "c:import" {
            continue;
        }
        if parse_attrs(&f.text[t.inner_start..t.inner_end], t.inner_start)
            .iter()
            .any(|(n, v, _)| n == "url" && attr_request_derived(v, Ctx::Other, &f.tainted))
        {
            hits.push(Hit::new(t.start, t.end));
        }
    }
    hits
}

fn scriptlet_sink_hits(src: &str, sink: &Regex) -> Vec<Hit> {
    let f = jsp_parse(src);
    let mut hits = Vec::new();
    for t in &f.tokens {
        if !matches!(t.kind, JspKind::Scriptlet { .. }) {
            continue;
        }
        let code = &f.text[t.inner_start..t.inner_end];
        for (s, e, args) in call_sites(code, sink) {
            if java_expr_request_derived(args, Ctx::Other, &f.tainted) {
                hits.push(Hit::new(t.inner_start + s, t.inner_start + e));
            }
        }
    }
    hits
}

fn jsp_command_injection(src: &str) -> Vec<Hit> {
    scriptlet_sink_hits(src, re!(r"(?:\.\s*exec|\bnew\s+ProcessBuilder)\s*\("))
}

fn jsp_sql_injection(src: &str) -> Vec<Hit> {
    scriptlet_sink_hits(
        src,
        re!(
            r"\.\s*(?:execute|executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall)\s*\("
        ),
    )
}
