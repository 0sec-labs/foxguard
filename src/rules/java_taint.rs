//! Intraprocedural, flow-insensitive taint analysis for Java.
//!
//! Java is the next enterprise-heavy language after the existing
//! Python, JavaScript/TypeScript, Go, Kotlin, and C engines. This engine
//! intentionally mirrors the Kotlin implementation shape: grammar-specific
//! source/sink matching stays local, while the public surface reuses the
//! shared `TaintSpec`, `NodeMatcher`, and `TaintFinding` types.
//!
//! Scope:
//! - Per method / constructor / lambda body. Nested lambdas are analyzed
//!   independently and skipped by their parent scope.
//! - Per file. No Java cross-file or type-resolution pass yet.
//! - Flow-insensitive within source order. Clean reassignment clears a name.
//! - String concatenation, method calls on tainted receivers, constructor
//!   wrappers, and direct nested source calls propagate taint.
//! - Sanitizer calls listed on the `TaintSpec` produce clean values.

use crate::rules::common::{walk_tree, AliasTable};
use crate::rules::cross_file::{CrossFileSummaryMap, FunctionTaintSummary, ParamSinkFlow};
use crate::rules::taint_engine::{
    cross_file_taint_finding, walk_scope_nodes as walk_taint_scope_nodes,
};
pub use crate::rules::taint_engine::{
    LabelPolicy, NodeMatcher, Propagator, TaintFinding, TaintSpec,
};
mod guards;
mod html_values;
mod sql;

pub(crate) use sql::{is_jdbc_template_sql_call, is_plausible_jdbc_execute};
use sql::{is_sql_text_method, sql_text_argument_taint};

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use tree_sitter::Node;

#[derive(Clone, Debug)]
struct TaintInfo {
    description: String,
    line: usize,
    hops: u8,
    /// Optional taint-**labels** set carried by this value (Semgrep advanced
    /// taint mode). `None` = the historical unlabeled/boolean behavior (every
    /// existing engine path and rule is unchanged). `Some(set)` is populated
    /// only when a [`LabelPolicy`] is active for the rule under analysis; the
    /// sink then fires only when the set satisfies the policy's boolean
    /// `requires:` (a single positive label like `CONCAT`, or a negation like
    /// `INPUT and not CLEAN`).
    labels: Option<BTreeSet<String>>,
}

/// Taint of local names within one scope.
///
/// The walk that builds it is flow-insensitive, but a clean reassignment must
/// only hide taint from the statements that come after it: `exec(p); p = "x";`
/// still sends `p` to the sink. Taint and unconditional clears are therefore
/// recorded with the byte offset at which they take effect and read back with
/// [`TaintState::info_at`].
#[derive(Default)]
struct TaintState {
    tainted: HashMap<String, TaintInfo>,
    /// Offsets after which a name holds a clean value (straight-line only).
    clears: HashMap<String, BTreeSet<usize>>,
    /// Offsets at which a name became tainted.
    events: HashMap<String, BTreeSet<usize>>,
    /// Offset at which the node being walked takes effect.
    cursor: usize,
}

impl TaintState {
    fn taint(&mut self, name: String, info: TaintInfo) {
        self.events
            .entry(name.clone())
            .or_default()
            .insert(self.cursor);
        self.tainted.insert(name, info);
    }

    fn clear(&mut self, name: &str) {
        self.clears
            .entry(name.to_string())
            .or_default()
            .insert(self.cursor);
    }

    /// Whether the name was ever tainted, ignoring clean reassignments.
    fn info(&self, name: &str) -> Option<&TaintInfo> {
        self.tainted.get(name)
    }

    /// Taint of `name` as read at `at`. A clean reassignment before `at` hides
    /// it unless the name was tainted again between the two, or, inside a loop,
    /// later in a loop that also contains `at` (the value flows around the back
    /// edge).
    fn info_at(&self, name: &str, at: Node<'_>) -> Option<&TaintInfo> {
        let info = self.tainted.get(name)?;
        let pos = at.start_byte();
        let Some(clear) = self
            .clears
            .get(name)
            .and_then(|c| c.range(..=pos).next_back())
        else {
            return Some(info);
        };
        let events = self.events.get(name)?;
        if events.range(clear + 1..=pos).next().is_some() {
            return Some(info);
        }
        let mut up = at.parent();
        while let Some(n) = up {
            if matches!(
                n.kind(),
                "for_statement" | "enhanced_for_statement" | "while_statement" | "do_statement"
            ) && events.range(pos + 1..n.end_byte()).next().is_some()
            {
                return Some(info);
            }
            up = n.parent();
        }
        None
    }
}

/// Run the Java taint engine over every method, constructor, and lambda
/// inside `root`.
///
/// The alias table parameter is reserved for future import-aware Java
/// matching. Java source/sink specs today match simple receiver and type
/// names because the built-in rules target common servlet and Spring shapes.
pub fn analyze_tree(
    root: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    aliases: Option<&AliasTable>,
) -> Vec<TaintFinding> {
    analyze_tree_with_propagators(root, source, spec, aliases, &default_propagators())
}

/// Container and builder mutators whose arguments end up inside the receiver:
/// `list.add(x)`, `map.put(k, x)`, `sb.append(x)`. Reading the container back
/// (`list.get(0)`, `sb.toString()`) then yields tainted data. The flow-sensitive
/// veto in `java_flow` still clears reads that provably return a constant.
fn default_propagators() -> Vec<Propagator> {
    [
        "add",
        "addAll",
        "put",
        "putAll",
        "append",
        "insert",
        "push",
        "offer",
        "addFirst",
        "addLast",
        "addElement",
    ]
    .iter()
    .map(|m| Propagator {
        method: Some((*m).to_string()),
        description: format!("{m}() stores its argument in the receiver"),
    })
    .collect()
}

/// Like [`analyze_tree`] but also applies a list of taint [`Propagator`]s
/// during each function's walk. Used by the Semgrep YAML bridge to honor
/// `pattern-propagators` (e.g. `(StringBuilder $SB).append($X)`); the built-in
/// Java rules call [`analyze_tree`] with no propagators.
pub fn analyze_tree_with_propagators(
    root: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    aliases: Option<&AliasTable>,
    propagators: &[Propagator],
) -> Vec<TaintFinding> {
    analyze_tree_labeled(root, source, spec, aliases, propagators, None)
}

/// Like [`analyze_tree_with_propagators`] but also honors a taint-**labels**
/// [`LabelPolicy`] (Semgrep advanced taint mode, `CONCAT`-family slice). With
/// `policy = None` this is byte-for-byte the historical unlabeled behavior, so
/// every existing built-in and Semgrep rule is unaffected. With `policy =
/// Some(..)` primary sources emit the policy's source label, values passing
/// through string-building nodes are conditionally relabeled, and a sink fires
/// only when the reaching value carries the policy's required label.
pub fn analyze_tree_labeled(
    root: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    _aliases: Option<&AliasTable>,
    propagators: &[Propagator],
    policy: Option<&LabelPolicy>,
) -> Vec<TaintFinding> {
    let mut findings = Vec::new();
    walk_tree(root, source, &mut |node, src| {
        if is_scope_node(node.kind()) {
            analyze_scope(node, src, spec, propagators, policy, &mut findings);
        }
    });
    findings
}

/// Rule id for request data reaching an argument of a fixed, non-shell program.
/// The command-injection sinks find these flows; a fixed program rules out
/// shell metacharacters but not option injection (`find -exec`, `tar
/// --checkpoint-action`, `git -c`, `curl -o`, `ssh -o ProxyCommand`), so they are
/// reported under their own rule instead of being dropped.
pub const ARGUMENT_INJECTION_RULE: &str = "java/taint-argument-injection";

/// Whether `finding` (from [`analyze_tree`]) is reported by rule `rule_id`: the
/// argument-injection rule owns the findings tagged for it, every other rule
/// the rest.
pub fn finding_belongs_to(rule_id: &str, finding: &TaintFinding) -> bool {
    (finding.rule_id_hint.as_deref() == Some(ARGUMENT_INJECTION_RULE))
        == (rule_id == ARGUMENT_INJECTION_RULE)
}

/// All Java taint rule IDs paired with their specs.
pub fn java_taint_rule_specs() -> Vec<(&'static str, TaintSpec)> {
    vec![
        ("java/taint-sql-injection", sql_injection_spec()),
        ("java/taint-command-injection", command_injection_spec()),
        // Same sinks as command injection; reports only the flows whose program
        // is a fixed non-shell executable (see `ARGUMENT_INJECTION_RULE`).
        (ARGUMENT_INJECTION_RULE, command_injection_spec()),
        ("java/taint-path-traversal", path_traversal_spec()),
        ("java/taint-ldap-injection", ldap_injection_spec()),
        ("java/taint-xpath-injection", xpath_injection_spec()),
        ("java/taint-ssrf", ssrf_spec()),
        (
            "java/taint-unsafe-deserialization",
            unsafe_deserialization_spec(),
        ),
        ("java/taint-trust-boundary", trust_boundary_spec()),
        // --- expression-language, JNDI and log injection (issue #642) ---
        (
            "java/taint-expression-language-injection",
            expression_language_injection_spec(),
        ),
        ("java/taint-jndi-injection", jndi_injection_spec()),
        ("java/taint-log-injection", log_injection_spec()),
        // --- end expression-language, JNDI and log injection ---
        // XXE, reflected XSS and open redirect: specs and guards in `guards.rs`.
        (guards::XXE_RULE, guards::xxe_spec()),
        (guards::XSS_RULE, guards::xss_spec()),
        (guards::OPEN_REDIRECT_RULE, guards::open_redirect_spec()),
    ]
}

/// Shared sources for Java taint rules.
///
/// Covers servlet request reads, Spring MVC annotated handler parameters,
/// and environment variables for CLI/service entry points.
pub fn java_taint_sources() -> Vec<NodeMatcher> {
    let mut sources = Vec::new();
    for receiver in ["request", "req"] {
        for method in [
            "getParameter",
            "getParameterMap",
            "getParameterValues",
            "getHeader",
            "getHeaders",
            "getParameterNames",
            "getHeaderNames",
            "getRequestURI",
            "getRequestURL",
            "getPathInfo",
            "getQueryString",
            "getInputStream",
            "getReader",
            "getCookies",
        ] {
            sources.push(NodeMatcher::Call {
                canonical: format!("{receiver}.{method}"),
                description: format!("HttpServletRequest.{method}()"),
            });
        }
    }
    // Any variable, parameter or field DECLARED as a servlet request, whatever
    // it is called (`HttpServletRequest httpRequest`, `ServletRequest r`).
    sources.push(NodeMatcher::TypedReceiverCall {
        receiver_types: strings(&[
            "HttpServletRequest",
            "ServletRequest",
            "HttpServletRequestWrapper",
            "ServletRequestWrapper",
        ]),
        receiver_hints: vec![],
        methods: strings(&[
            "getParameter",
            "getParameterMap",
            "getParameterValues",
            "getParameterNames",
            "getHeader",
            "getHeaders",
            "getHeaderNames",
            "getRequestURI",
            "getRequestURL",
            "getPathInfo",
            "getPathTranslated",
            "getQueryString",
            "getServletPath",
            "getInputStream",
            "getReader",
            "getCookies",
        ]),
        arg_indices: vec![],
        fixed_program_safe: false,
        description: "HttpServletRequest data".into(),
    });
    // Cookie contents, however the cookie was obtained.
    sources.push(NodeMatcher::TypedReceiverCall {
        receiver_types: strings(&["Cookie"]),
        receiver_hints: vec![],
        methods: strings(&["getValue", "getName"]),
        arg_indices: vec![],
        fixed_program_safe: false,
        description: "Cookie.getValue()".into(),
    });
    sources.push(NodeMatcher::Call {
        canonical: "System.getenv".into(),
        description: "System.getenv()".into(),
    });
    sources.push(NodeMatcher::ParamName {
        names: vec![
            "@RequestParam".into(),
            "@RequestBody".into(),
            "@PathVariable".into(),
            "@RequestHeader".into(),
            "@CookieValue".into(),
            "@ModelAttribute".into(),
        ],
        description: "Spring MVC annotated parameter".into(),
    });
    sources
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn sql_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::MethodName {
                method: "executeQuery".into(),
                description: "executeQuery() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "execute".into(),
                description: "execute() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "createQuery".into(),
                description: "createQuery() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "createNativeQuery".into(),
                description: "createNativeQuery() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "prepareStatement".into(),
                description: "prepareStatement() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "prepareCall".into(),
                description: "prepareCall() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "executeUpdate".into(),
                description: "executeUpdate() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "executeLargeUpdate".into(),
                description: "executeLargeUpdate() with tainted query".into(),
            },
            NodeMatcher::MethodName {
                method: "addBatch".into(),
                description: "addBatch() with tainted query".into(),
            },
            // Spring JDBC: the SQL text is the first argument. Values bound at
            // later positions are parameters, never part of the statement.
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&[
                    "JdbcTemplate",
                    "JdbcOperations",
                    "NamedParameterJdbcTemplate",
                    "NamedParameterJdbcOperations",
                    "JdbcDaoSupport",
                ]),
                receiver_hints: strings(&["jdbctemplate"]),
                methods: strings(&[
                    "query",
                    "queryForObject",
                    "queryForList",
                    "queryForMap",
                    "queryForLong",
                    "queryForInt",
                    "queryForRowSet",
                    "queryForStream",
                    "update",
                    "batchUpdate",
                ]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "JdbcTemplate query with tainted SQL text".into(),
            },
        ],
        sanitizers: vec![],
    }
}

fn command_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            // `Runtime.getRuntime().exec(..)`, `Runtime r = ..; r.exec(..)` and
            // any receiver whose name mentions the runtime.
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["Runtime"]),
                receiver_hints: strings(&["runtime"]),
                methods: strings(&["exec"]),
                arg_indices: vec![],
                fixed_program_safe: true,
                description: "Runtime.exec() with tainted argument".into(),
            },
            NodeMatcher::TypedConstructorSink {
                type_names: strings(&["ProcessBuilder"]),
                arg_indices: vec![],
                fixed_program_safe: true,
                description: "ProcessBuilder() with tainted argument".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["ProcessBuilder"]),
                receiver_hints: vec![],
                methods: strings(&["command"]),
                arg_indices: vec![],
                fixed_program_safe: true,
                description: "ProcessBuilder.command() with tainted argument".into(),
            },
        ],
        sanitizers: vec![],
    }
}

fn path_traversal_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::TypedConstructorSink {
                type_names: strings(&[
                    "File",
                    "FileInputStream",
                    "FileOutputStream",
                    "FileReader",
                    "FileWriter",
                    "RandomAccessFile",
                ]),
                arg_indices: vec![],
                fixed_program_safe: false,
                description: "file or stream constructor with tainted path".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["Paths", "Path"]),
                receiver_hints: vec![],
                methods: strings(&["get", "of"]),
                arg_indices: vec![],
                fixed_program_safe: false,
                description: "Paths.get() with tainted path".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["Files"]),
                receiver_hints: vec![],
                methods: strings(&[
                    "readAllBytes",
                    "readAllLines",
                    "readString",
                    "lines",
                    "newInputStream",
                    "newOutputStream",
                    "newBufferedReader",
                    "newBufferedWriter",
                    "write",
                    "writeString",
                    "copy",
                    "move",
                    "delete",
                    "deleteIfExists",
                    "createFile",
                    "createDirectory",
                    "createDirectories",
                    "list",
                    "walk",
                    "newDirectoryStream",
                ]),
                arg_indices: vec![],
                fixed_program_safe: false,
                description: "Files method with tainted path".into(),
            },
        ],
        sanitizers: vec![],
    }
}

/// LDAP search filters and names built from request data. The parameterised
/// form `search(name, "(uid={0})", new Object[] { value }, ..)` keeps the
/// request data out of the first two arguments and is therefore quiet.
fn ldap_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![NodeMatcher::TypedReceiverCall {
            receiver_types: strings(&[
                "DirContext",
                "InitialDirContext",
                "LdapContext",
                "InitialLdapContext",
            ]),
            receiver_hints: vec![],
            methods: strings(&["search"]),
            arg_indices: vec![0, 1],
            fixed_program_safe: false,
            description: "DirContext.search() with tainted name or filter".into(),
        }],
        sanitizers: vec![],
    }
}

/// XPath expressions built from request data. Variable bindings through an
/// `XPathVariableResolver` never appear in the expression text.
fn xpath_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["XPath"]),
                receiver_hints: vec![],
                methods: strings(&["evaluate", "evaluateExpression", "compile"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "XPath expression with tainted text".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: vec![],
                receiver_hints: vec![],
                methods: strings(&["selectNodes", "selectSingleNode"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "XPath selection with tainted expression".into(),
            },
        ],
        sanitizers: vec![],
    }
}

fn ssrf_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::Call {
                canonical: "URL".into(),
                description: "URL() with tainted target".into(),
            },
            NodeMatcher::Call {
                canonical: "URI".into(),
                description: "URI() with tainted target".into(),
            },
            NodeMatcher::MethodName {
                method: "getForObject".into(),
                description: "RestTemplate.getForObject() with tainted URL".into(),
            },
            NodeMatcher::MethodName {
                method: "getForEntity".into(),
                description: "RestTemplate.getForEntity() with tainted URL".into(),
            },
            NodeMatcher::MethodName {
                method: "postForObject".into(),
                description: "RestTemplate.postForObject() with tainted URL".into(),
            },
            NodeMatcher::MethodName {
                method: "postForEntity".into(),
                description: "RestTemplate.postForEntity() with tainted URL".into(),
            },
            NodeMatcher::MethodName {
                method: "exchange".into(),
                description: "RestTemplate.exchange() with tainted URL".into(),
            },
        ],
        sanitizers: vec![],
    }
}

fn unsafe_deserialization_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::Call {
                canonical: "ObjectInputStream".into(),
                description: "ObjectInputStream() with tainted stream".into(),
            },
            NodeMatcher::Call {
                canonical: "XMLDecoder".into(),
                description: "XMLDecoder() with tainted stream".into(),
            },
            NodeMatcher::MethodName {
                method: "load".into(),
                description: "Yaml.load() with tainted data".into(),
            },
            NodeMatcher::MethodName {
                method: "loadAs".into(),
                description: "Yaml.loadAs() with tainted data".into(),
            },
        ],
        sanitizers: vec![],
    }
}

/// Request data written into the HTTP session. The session is the server's
/// trusted store: whatever lands in it is later read back as if the server had
/// vetted it, so unvalidated request input crosses a trust boundary there.
fn trust_boundary_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::Call {
                canonical: "session.setAttribute".into(),
                description: "HttpSession.setAttribute() with request-derived name or value".into(),
            },
            NodeMatcher::Call {
                canonical: "session.putValue".into(),
                description: "HttpSession.putValue() with request-derived name or value".into(),
            },
        ],
        sanitizers: vec![],
    }
}

// ─── Expression-language, JNDI and log injection (issue #642) ───────────────

/// Expression strings built from request data and handed to an evaluator that
/// can call methods: Spring SpEL, OGNL, MVEL and `javax.el` / `jakarta.el`.
///
/// Sink descriptions that start with `SpEL ` also take the
/// `SimpleEvaluationContext` guard (see `guards.rs`): the expression is
/// recognised as safe only when every evaluation of it passes such a context.
/// Template text that merely contains `#{..}` is not a sink; only the
/// expression argument is checked.
fn expression_language_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&[
                    "ExpressionParser",
                    "SpelExpressionParser",
                    "TemplateAwareExpressionParser",
                ]),
                receiver_hints: strings(&["expressionparser", "spelparser"]),
                methods: strings(&["parseExpression", "parseRaw"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "SpEL ExpressionParser.parseExpression() with tainted expression"
                    .into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["Ognl", "OgnlUtil"]),
                receiver_hints: vec![],
                methods: strings(&[
                    "getValue",
                    "setValue",
                    "parseExpression",
                    "compileExpression",
                ]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "OGNL expression with tainted text".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["MVEL"]),
                receiver_hints: vec![],
                methods: strings(&[
                    "eval",
                    "evalToString",
                    "evalToBoolean",
                    "compileExpression",
                    "compileGetExpression",
                    "executeExpression",
                ]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "MVEL expression with tainted text".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["ExpressionFactory"]),
                receiver_hints: strings(&["expressionfactory", "exprfactory"]),
                methods: strings(&["createValueExpression", "createMethodExpression"]),
                arg_indices: vec![1],
                fixed_program_safe: false,
                description: "EL ExpressionFactory expression with tainted text".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["ELProcessor"]),
                receiver_hints: vec![],
                methods: strings(&["eval", "getValue", "setValue", "defineBean"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "EL ELProcessor expression with tainted text".into(),
            },
        ],
        sanitizers: vec![],
    }
}

/// JNDI names built from request data. A lookup of an attacker-chosen name can
/// reach a remote LDAP or RMI server and load a hostile object. Sink
/// descriptions start with `JNDI ` so the allow-list / constant-prefix guard in
/// `guards.rs` applies to every one of them.
fn jndi_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&[
                    "InitialContext",
                    "Context",
                    "DirContext",
                    "InitialDirContext",
                    "LdapContext",
                    "InitialLdapContext",
                    "JndiTemplate",
                    "JndiLocatorDelegate",
                ]),
                receiver_hints: strings(&["initialcontext", "jndi"]),
                methods: strings(&["lookup", "lookupLink"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "JNDI Context.lookup() with tainted name".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["JdbcRowSetImpl", "JdbcRowSet"]),
                receiver_hints: vec![],
                methods: strings(&["setDataSourceName"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "JNDI JdbcRowSetImpl.setDataSourceName() with tainted name".into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["JndiObjectFactoryBean", "JndiObjectLocator"]),
                receiver_hints: vec![],
                methods: strings(&["setJndiName"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: "JNDI setJndiName() with tainted name".into(),
            },
        ],
        sanitizers: vec![],
    }
}

fn numeric_or_boolean_sanitizers() -> Vec<NodeMatcher> {
    const CALLS: &[&str] = &[
        "Integer.parseInt",
        "Integer.valueOf",
        "Integer.decode",
        "Long.parseLong",
        "Long.valueOf",
        "Long.decode",
        "Double.parseDouble",
        "Double.valueOf",
        "Float.parseFloat",
        "Float.valueOf",
        "Short.parseShort",
        "Short.valueOf",
        "Byte.parseByte",
        "Byte.valueOf",
        "Boolean.parseBoolean",
        "Boolean.valueOf",
    ];
    CALLS
        .iter()
        .map(|c| NodeMatcher::Call {
            canonical: (*c).into(),
            description: format!("{c}()"),
        })
        .chain(std::iter::once(NodeMatcher::MethodName {
            method: "<numeric-accessor>".into(),
            description: guards::NUMERIC_ACCESSOR.into(),
        }))
        .collect()
}

fn is_numeric_or_boolean_type(ty: &str) -> bool {
    matches!(
        type_final_segment(ty.trim()),
        "int"
            | "long"
            | "double"
            | "float"
            | "short"
            | "byte"
            | "boolean"
            | "Integer"
            | "Long"
            | "Double"
            | "Float"
            | "Short"
            | "Byte"
            | "Boolean"
            | "BigInteger"
            | "BigDecimal"
    )
}

/// Request data written into a log record without neutralising CR and LF, so an
/// attacker can forge log lines. Parameterised logging (`log.info("x {}", v)`)
/// does not neutralise line breaks, so every argument is checked.
///
/// Log4Shell-style message lookups (`${jndi:..}` expanded by a vulnerable
/// Log4j) are out of scope: that is a library flaw, reported by dependency
/// scanning, not a property of the logging call.
fn log_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![NodeMatcher::TypedReceiverCall {
            receiver_types: strings(&[
                "Logger",
                "Log",
                "ExtendedLogger",
                "LocationAwareLogger",
                "Category",
            ]),
            receiver_hints: strings(&["logger"]),
            methods: strings(&[
                "trace", "debug", "info", "warn", "error", "fatal", "log", "severe", "warning",
                "config", "fine", "finer", "finest",
            ]),
            arg_indices: vec![],
            fixed_program_safe: false,
            description: "log call with tainted message".into(),
        }],
        sanitizers: {
            // Routed to `guards::is_crlf_neutraliser`: replace / replaceAll that
            // removes both CR and LF, the escapers in `ESCAPE_CALLS`, and the
            // log-sanitising helpers in `LOG_HELPER_NAMES`.
            let mut s = vec![NodeMatcher::MethodName {
                method: "<crlf-neutraliser>".into(),
                description: guards::CRLF_NEUTRALISER.into(),
            }];
            s.extend(numeric_or_boolean_sanitizers());
            s
        },
    }
}

// ─── Cross-file (interprocedural across files) taint ─────────────────────
//
// Scope of the Java cross-file pass (deliberately narrow; see
// `docs/taint-tracking.md`):
//
// * **Resolution is NAME-based, not type-based.** A method declaration is
//   summarized by its bare method name. A call site resolves to a summary
//   whenever the invoked method name matches a summarized method in a
//   sibling file of the same directory (used as a same-package proxy, the
//   way the Go engine treats same-directory `.go` files). This intentionally
//   over-approximates: `helper.process(x)`, `Helper.process(x)`, and a bare
//   `process(x)` all resolve to *any* same-package `process` summary,
//   regardless of the receiver's declared type.
// * **Bounded multi-hop IS modeled.** A helper `f` that forwards its parameter
//   into another same-directory helper `g` which sinks it (`A → f → g → sink`)
//   is captured by [`compose_cross_file_summaries`], the per-file step of the
//   scanner's bounded multi-hop fixpoint (see `docs/taint-tracking.md`).
// * **What is NOT modeled:** instance-method dispatch through interfaces or
//   subclasses, method overloads (same name, different arity/types — only
//   arity is checked via the argument count), `import`-based class resolution
//   across packages/directories, and cross-file chains deeper than the hop cap.
//   These need a Java type/symbol table the engine does not build.

/// Extract cross-file taint summaries for every method declaration in `root`.
///
/// Pass 1 of the two-pass scanner. For each method, every parameter is
/// treated as a synthetic taint source; a parameter that reaches a sink
/// records a [`ParamSinkFlow`], and a parameter that flows to a `return`
/// records a `params_to_return` index. Summaries are keyed by the bare
/// method name (last-write-wins on name collisions, mirroring Go).
pub fn extract_cross_file_summaries(
    root: Node<'_>,
    source: &str,
    _aliases: Option<&AliasTable>,
    rule_specs: &[(&str, TaintSpec)],
) -> Vec<FunctionTaintSummary> {
    extract_method_summaries(root, source, rule_specs)
        .into_iter()
        .map(|m| m.summary)
        .collect()
}

/// A method summary with the method's identity: the class chain it is declared in, its first line
/// and its arity, so a consumer can tell same-named methods and overloads apart.
#[derive(Debug, Clone)]
pub struct MethodSummary {
    /// Enclosing classes, outermost first, joined with `.` (`Outer.Inner`); empty outside a class.
    pub class: String,
    /// 1-based line of the method declaration.
    pub line: usize,
    pub arity: usize,
    pub summary: FunctionTaintSummary,
}

/// Per-method summaries with their declaration identity (see [`extract_cross_file_summaries`]).
pub fn extract_method_summaries(
    root: Node<'_>,
    source: &str,
    rule_specs: &[(&str, TaintSpec)],
) -> Vec<MethodSummary> {
    let mut summaries = Vec::new();
    walk_tree(root, source, &mut |node, src| {
        if node.kind() != "method_declaration" {
            return;
        }
        let Some(method_name) = node
            .child_by_field_name("name")
            .map(|n| node_text(n, src).to_string())
        else {
            return;
        };
        let param_names = method_param_names(node, src);
        let arity = param_names.len();
        if let Some(summary) =
            summarize_java_method(node, &method_name, &param_names, src, rule_specs)
        {
            let mut chain: Vec<String> = Vec::new();
            let mut up = node.parent();
            while let Some(p) = up {
                if matches!(
                    p.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "record_declaration"
                ) {
                    if let Some(n) = p.child_by_field_name("name") {
                        chain.push(node_text(n, src).to_string());
                    }
                }
                up = p.parent();
            }
            chain.reverse();
            summaries.push(MethodSummary {
                class: chain.join("."),
                line: node.start_position().row + 1,
                arity,
                summary,
            });
        }
    });
    summaries
}

/// The parameter names of a method/constructor/lambda scope, in order.
fn method_param_names(scope_node: Node<'_>, source: &str) -> Vec<String> {
    scope_parameter_nodes(scope_node)
        .into_iter()
        .filter_map(|node| formal_parameter_name(node, source).map(|s| s.to_string()))
        .collect()
}

/// Build a [`FunctionTaintSummary`] for a single method, or `None` if no
/// parameter reaches a sink or a return value.
fn summarize_java_method(
    method_node: Node<'_>,
    method_name: &str,
    param_names: &[String],
    source: &str,
    rule_specs: &[(&str, TaintSpec)],
) -> Option<FunctionTaintSummary> {
    if param_names.is_empty() {
        return None;
    }

    let mut params_to_sink: Vec<ParamSinkFlow> = Vec::new();
    let mut params_to_return: Vec<usize> = Vec::new();

    for (param_idx, param_name) in param_names.iter().enumerate() {
        if java_param_flows_to_return(method_node, param_name, source) {
            params_to_return.push(param_idx);
        }

        for (rule_id, rule_spec) in rule_specs {
            let synthetic = TaintSpec {
                sources: vec![NodeMatcher::ParamName {
                    names: vec![param_name.clone()],
                    description: format!("parameter '{param_name}'"),
                }],
                sinks: rule_spec.sinks.clone(),
                sanitizers: rule_spec.sanitizers.clone(),
            };
            let mut findings = Vec::new();
            analyze_scope(method_node, source, &synthetic, &[], None, &mut findings);
            if let Some(finding) = findings.iter().find(|f| finding_belongs_to(rule_id, f)) {
                params_to_sink.push(ParamSinkFlow {
                    param_index: param_idx,
                    sink_rule_id: rule_id.to_string(),
                    sink_description: finding.sink_description.clone(),
                });
            }
        }
    }

    if params_to_sink.is_empty() && params_to_return.is_empty() {
        return None;
    }

    Some(FunctionTaintSummary {
        name: method_name.to_string(),
        params_to_return,
        params_to_sink,
    })
}

/// Does `param_name`, treated as a taint source, reach a `return` statement?
fn java_param_flows_to_return(method_node: Node<'_>, param_name: &str, source: &str) -> bool {
    let synthetic = TaintSpec {
        sources: vec![NodeMatcher::ParamName {
            names: vec![param_name.to_string()],
            description: format!("parameter '{param_name}'"),
        }],
        sinks: vec![],
        sanitizers: vec![],
    };
    let body = find_scope_body(method_node).unwrap_or(method_node);
    let mut state = TaintState::default();
    collect_param_sources(method_node, source, &synthetic, None, &mut state);
    for _ in 0..3 {
        propagate_assignments(body, source, &synthetic, &[], None, &mut state);
    }

    let mut flows = false;
    walk_scope_nodes(body, source, &mut |node, src| {
        if flows || node.kind() != "return_statement" {
            return;
        }
        if let Some(expr) = node.named_child(0) {
            if expression_taint(expr, src, &synthetic, None, &state).is_some() {
                flows = true;
            }
        }
    });
    flows
}

/// Cross-file resolution info for the Java engine.
///
/// `same_package_paths` are the canonical paths of sibling Java files in the
/// same directory (the same-package proxy); `summaries` is the pass-1 map
/// keyed by canonical path; `allowed_rule_ids` gates which rules may emit
/// cross-file findings in the current run.
pub struct CrossFileInfo<'a> {
    pub same_package_paths: &'a [PathBuf],
    pub summaries: &'a CrossFileSummaryMap,
    pub allowed_rule_ids: &'a HashSet<String>,
}

/// Pass 2 cross-file resolution: walk every scope, compute its intra-file
/// taint state, and for each helper-method call that resolves to a sibling
/// summary, emit a finding when a tainted argument lands on a parameter with
/// a recorded sink flow.
///
/// Returns findings whose `rule_id_hint` carries the attributed rule id.
pub fn extract_cross_file_findings(
    root: Node<'_>,
    source: &str,
    rule_specs: &[(&str, TaintSpec)],
    cross_file: &CrossFileInfo<'_>,
) -> Vec<TaintFinding> {
    // The caller-side taint state is driven by the real sources (shared
    // across the built-in Java rules); union them so an inline source
    // argument like `helper(request.getParameter("x"))` is recognized.
    let mut source_spec = TaintSpec::default();
    for (_, spec) in rule_specs {
        source_spec.sources.extend(spec.sources.iter().cloned());
        source_spec
            .sanitizers
            .extend(spec.sanitizers.iter().cloned());
    }

    let mut out = Vec::new();
    walk_tree(root, source, &mut |node, src| {
        if is_scope_node(node.kind()) {
            resolve_cross_file_scope(node, src, &source_spec, cross_file, &mut out);
        }
    });
    out
}

fn resolve_cross_file_scope(
    scope_node: Node<'_>,
    source: &str,
    source_spec: &TaintSpec,
    cross_file: &CrossFileInfo<'_>,
    out: &mut Vec<TaintFinding>,
) {
    let body = find_scope_body(scope_node).unwrap_or(scope_node);
    let mut state = TaintState::default();
    collect_param_sources(scope_node, source, source_spec, None, &mut state);
    for _ in 0..3 {
        propagate_assignments(body, source, source_spec, &[], None, &mut state);
    }

    walk_scope_nodes(body, source, &mut |node, src| {
        if node.kind() != "method_invocation" {
            return;
        }
        let Some(method_name) = call_method_name(node, src) else {
            return;
        };
        let Some(summary) = lookup_cross_file_summary(cross_file, method_name) else {
            return;
        };
        let Some(args) = node.child_by_field_name("arguments") else {
            return;
        };
        let mut cursor = args.walk();
        let arg_nodes: Vec<Node<'_>> = args.named_children(&mut cursor).collect();

        for flow in &summary.params_to_sink {
            if !cross_file.allowed_rule_ids.contains(&flow.sink_rule_id) {
                continue;
            }
            if flow.param_index >= arg_nodes.len() {
                continue;
            }
            let arg = arg_nodes[flow.param_index];
            if let Some(info) = expression_taint(arg, src, source_spec, None, &state) {
                out.push(cross_file_taint_finding(
                    node,
                    info.description,
                    info.line,
                    &flow.sink_description,
                    method_name,
                    &flow.sink_rule_id,
                ));
            }
        }
    });
}

/// Every method name this file invokes (`method_invocation` nodes anywhere in
/// the tree). Cross-file resolution is name-based, so a file can only depend on
/// sibling files that define one of these names. The scanner uses this to
/// narrow a file's same-package dependency set during multi-hop composition.
pub fn invoked_method_names(root: Node<'_>, source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    walk_tree(root, source, &mut |node, src| {
        if let Some(name) = call_method_name(node, src) {
            names.insert(name.to_string());
        }
    });
    names
}

fn lookup_cross_file_summary<'a>(
    cross_file: &'a CrossFileInfo<'_>,
    method_name: &str,
) -> Option<&'a FunctionTaintSummary> {
    for path in cross_file.same_package_paths {
        if let Some(file_summaries) = cross_file.summaries.get(path) {
            if let Some(summary) = file_summaries.iter().find(|s| s.name == method_name) {
                return Some(summary);
            }
        }
    }
    None
}

/// Re-derive a file's cross-file summaries with same-package call resolution
/// enabled, composing the current summary map one hop deeper.
///
/// This is the Java counterpart of [`go_taint::compose_cross_file_summaries`]
/// and the per-file step of the scanner's **bounded multi-hop** fixpoint.
///
/// Java uses its OWN name-based, same-directory summary machinery (not the
/// shared `TaintLanguageAdapter` path Python/Go/JS use), so composition is
/// implemented directly here. For each method we seed one parameter at a time
/// as a synthetic source and propagate intra-file taint (the base summary
/// already over-approximates return/propagation *through* calls, so
/// `params_to_return` needs no cross-file step). We then resolve every
/// helper-method call that lands in a sibling summary: when a tainted argument
/// hits a param the sibling records in `params_to_sink`, THIS parameter reaches
/// that sink one hop deeper — e.g. `f(p)` whose body is `return g(p)` where the
/// sibling `g` sinks its argument gains `f`'s `params_to_sink` entry.
///
/// The scanner unions the returned flows into the existing summaries via
/// [`FunctionTaintSummary::merge_from`] and repeats until a fixpoint (no
/// change) or the hop bound is reached. `summaries` is a read-only snapshot
/// from the previous round, so each round adds exactly one hop; monotone growth
/// over a finite lattice guarantees termination, and the scanner's round cap is
/// a hard backstop against mutually-recursive helpers.
pub fn compose_cross_file_summaries(
    root: Node<'_>,
    source: &str,
    _aliases: Option<&AliasTable>,
    rule_specs: &[(&str, TaintSpec)],
    same_package_paths: &[PathBuf],
    summaries: &CrossFileSummaryMap,
    allowed_rule_ids: &HashSet<String>,
) -> Vec<FunctionTaintSummary> {
    let cross_file = CrossFileInfo {
        same_package_paths,
        summaries,
        allowed_rule_ids,
    };

    let mut out = Vec::new();
    walk_tree(root, source, &mut |node, src| {
        if node.kind() != "method_declaration" {
            return;
        }
        let Some(method_name) = node
            .child_by_field_name("name")
            .map(|n| node_text(n, src).to_string())
        else {
            return;
        };
        let param_names = method_param_names(node, src);
        if let Some(summary) = compose_java_method(
            node,
            &method_name,
            &param_names,
            src,
            rule_specs,
            &cross_file,
        ) {
            out.push(summary);
        }
    });
    out
}

/// Compose one method's cross-file `params_to_sink` flows: seed each parameter
/// as a source, propagate intra-file taint, and record a flow whenever a
/// tainted argument reaches a sibling helper's recorded sink. Returns `None`
/// when no parameter reaches a cross-file sink (the base summary already owns
/// the direct-sink and `params_to_return` facts).
fn compose_java_method(
    method_node: Node<'_>,
    method_name: &str,
    param_names: &[String],
    source: &str,
    rule_specs: &[(&str, TaintSpec)],
    cross_file: &CrossFileInfo<'_>,
) -> Option<FunctionTaintSummary> {
    if param_names.is_empty() {
        return None;
    }
    let body = find_scope_body(method_node).unwrap_or(method_node);

    // Sanitizers from every rule are unioned so a value cleaned before it
    // reaches the helper is not treated as tainted. Java's built-in rules ship
    // none today, but this keeps the composition sanitizer-aware for custom
    // rules and mirrors the shared-machinery languages.
    let mut sanitizers = Vec::new();
    for (_, rule_spec) in rule_specs {
        sanitizers.extend(rule_spec.sanitizers.iter().cloned());
    }

    let mut params_to_sink: Vec<ParamSinkFlow> = Vec::new();
    for (param_idx, param_name) in param_names.iter().enumerate() {
        let synthetic = TaintSpec {
            sources: vec![NodeMatcher::ParamName {
                names: vec![param_name.clone()],
                description: format!("parameter '{param_name}'"),
            }],
            sinks: vec![],
            sanitizers: sanitizers.clone(),
        };

        let mut state = TaintState::default();
        collect_param_sources(method_node, source, &synthetic, None, &mut state);
        for _ in 0..3 {
            propagate_assignments(body, source, &synthetic, &[], None, &mut state);
        }

        walk_scope_nodes(body, source, &mut |node, src| {
            if node.kind() != "method_invocation" {
                return;
            }
            let Some(callee) = call_method_name(node, src) else {
                return;
            };
            let Some(summary) = lookup_cross_file_summary(cross_file, callee) else {
                return;
            };
            let Some(args) = node.child_by_field_name("arguments") else {
                return;
            };
            let mut cursor = args.walk();
            let arg_nodes: Vec<Node<'_>> = args.named_children(&mut cursor).collect();

            for flow in &summary.params_to_sink {
                if !cross_file.allowed_rule_ids.contains(&flow.sink_rule_id) {
                    continue;
                }
                if flow.param_index >= arg_nodes.len() {
                    continue;
                }
                let arg = arg_nodes[flow.param_index];
                if expression_taint(arg, src, &synthetic, None, &state).is_none() {
                    continue;
                }
                let dup = params_to_sink
                    .iter()
                    .any(|f| f.param_index == param_idx && f.sink_rule_id == flow.sink_rule_id);
                if !dup {
                    params_to_sink.push(ParamSinkFlow {
                        param_index: param_idx,
                        sink_rule_id: flow.sink_rule_id.clone(),
                        sink_description: flow.sink_description.clone(),
                    });
                }
            }
        });
    }

    if params_to_sink.is_empty() {
        return None;
    }
    Some(FunctionTaintSummary {
        name: method_name.to_string(),
        params_to_return: Vec::new(),
        params_to_sink,
    })
}

fn analyze_scope(
    scope_node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    propagators: &[Propagator],
    policy: Option<&LabelPolicy>,
    out: &mut Vec<TaintFinding>,
) {
    let body = find_scope_body(scope_node).unwrap_or(scope_node);
    let mut state = TaintState::default();
    collect_param_sources(scope_node, source, spec, policy, &mut state);

    // Three passes cover the common `source -> local -> derived -> sink`
    // chain without adding a fixed-point loop to this deliberately small
    // intraprocedural engine. Propagators run inside the loop so a chain like
    // `source -> local -> sb.append(local) -> stmt.execute(sb.toString())`
    // resolves as taint flows through the body.
    for _ in 0..3 {
        propagate_assignments(body, source, spec, propagators, policy, &mut state);
    }
    find_sinks(body, source, spec, policy, &state, out);
}

/// Apply "argument taints receiver" [`Propagator`]s to one node: for a
/// `receiver.method(args)` call whose method matches a propagator and one of
/// whose arguments is tainted, mark the receiver variable tainted.
///
/// Confined to the tractable subset: the receiver must be a plain identifier
/// (`sb.append(x)`), not a nested member/index expression, so we never
/// over-taint a whole receiver chain. It runs inside the source-order
/// assignment walk, so a later read of the container sees the taint even when
/// the container is declared again on the next pass.
fn apply_propagator_call(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    propagators: &[Propagator],
    policy: Option<&LabelPolicy>,
    state: &mut TaintState,
) {
    if propagators.is_empty() || node.kind() != "method_invocation" {
        return;
    }
    let Some(recv) = node.child_by_field_name("object") else {
        return;
    };
    if recv.kind() != "identifier" {
        return;
    }
    let Some(method) = call_method_name(node, source) else {
        return;
    };
    if !propagators
        .iter()
        .any(|p| p.method.as_deref().is_none_or(|m| m == method))
    {
        return;
    }
    let recv_name = node_text(recv, source);
    // Already tainted — keep the existing (earlier/better) taint info.
    if state.info(recv_name).is_some() {
        return;
    }
    if let Some(info) = sink_argument_taint(node, source, spec, policy, state) {
        // A relabel propagator such as `(StringBuilder $SB).append($INPUT)`
        // with `label: CONCAT, requires: INPUT` builds a string on the
        // receiver: apply the string-building relabel so the receiver picks
        // up the emitted label (e.g. `CONCAT`).
        let info = relabel_through(node, source, info, policy);
        state.taint(recv_name.to_string(), bump_hops(info));
    }
}

fn collect_param_sources(
    scope_node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &mut TaintState,
) {
    let mut annotation_names: Vec<&str> = Vec::new();
    let mut bare_names: Vec<&str> = Vec::new();
    // `$`-prefixed name (`$PARAM`) is the any-parameter wildcard compiled from a
    // Semgrep `pattern-inside: function(...,$ARG,...) + focus-metavariable: $ARG`
    // source block: seed *every* parameter of the enclosing scope.
    let mut wildcard = false;
    for matcher in &spec.sources {
        if let NodeMatcher::ParamName { names, .. } = matcher {
            for name in names {
                if let Some(rest) = name.strip_prefix('@') {
                    annotation_names.push(rest);
                } else if name == crate::rules::taint_engine::ANY_PARAM_WILDCARD {
                    wildcard = true;
                } else {
                    bare_names.push(name.as_str());
                }
            }
        }
    }

    for node in scope_parameter_nodes(scope_node) {
        let Some(name) = formal_parameter_name(node, source) else {
            continue;
        };
        let text = node_text(node, source);
        let matched_annotation = annotation_names
            .iter()
            .find(|annotation| text.contains(&format!("@{annotation}")));

        // Typed-metavariable source `(HttpServletRequest $REQ)`: seed the
        // parameter when its DECLARED TYPE matches, regardless of name.
        let typed_desc = formal_parameter_type(node, source)
            .and_then(|ty| typed_source_description(spec, ty).map(|d| (d, name)));

        if let Some(annotation) = matched_annotation {
            state.taint(
                name.to_string(),
                TaintInfo {
                    description: format!("@{annotation} parameter '{name}'"),
                    line: node.start_position().row + 1,
                    hops: 0,
                    labels: source_labels(policy),
                },
            );
        } else if let Some((description, name)) = typed_desc {
            state.taint(
                name.to_string(),
                TaintInfo {
                    description,
                    line: node.start_position().row + 1,
                    hops: 0,
                    labels: source_labels(policy),
                },
            );
        } else if bare_names.contains(&name) || wildcard {
            state.taint(
                name.to_string(),
                TaintInfo {
                    description: format!("parameter '{name}'"),
                    line: node.start_position().row + 1,
                    hops: 0,
                    labels: source_labels(policy),
                },
            );
        }
    }
}

fn propagate_assignments(
    scope: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    propagators: &[Propagator],
    policy: Option<&LabelPolicy>,
    state: &mut TaintState,
) {
    walk_scope_nodes(scope, source, &mut |node, src| {
        state.cursor = node.end_byte();
        apply_propagator_call(node, src, spec, propagators, policy, state);
        if node.kind() == "variable_declarator" {
            let Some(name_node) = node.child_by_field_name("name") else {
                return;
            };
            let name = node_text(name_node, src).to_string();
            let Some(value) = node.child_by_field_name("value") else {
                return;
            };
            let decl_ty = local_declarator_type(node, src);
            if guards::drops_numeric_taint(spec) && decl_ty.is_some_and(is_numeric_or_boolean_type)
            {
                state.clear(&name);
                return;
            }
            match expression_taint(value, src, spec, policy, state) {
                Some(info) => state.taint(name, bump_hops(info)),
                None => {
                    // Typed-metavariable source `(HttpServletRequest $REQ)`
                    // applied to a local: `HttpServletRequest req = ...;`
                    // seeds `req` by its DECLARED TYPE even when the
                    // initializer is not itself tainted. Re-applied every
                    // propagation pass, so it survives the clean-reassignment
                    // clear above.
                    match decl_ty.and_then(|ty| typed_source_description(spec, ty)) {
                        Some(description) => state.taint(
                            name,
                            TaintInfo {
                                description,
                                line: node.start_position().row + 1,
                                hops: 0,
                                labels: source_labels(policy),
                            },
                        ),
                        None => state.clear(&name),
                    }
                }
            }
        }

        // Enhanced-for `for (Type v : collection)`: iterating a tainted
        // collection yields tainted elements, so seed the loop variable when the
        // iterated expression carries taint. This carries taint through the
        // cookie loop `for (Cookie c : request.getCookies())` in the
        // `tainted-session-from-http-request` fixture.
        if node.kind() == "enhanced_for_statement" {
            if let (Some(name_node), Some(iterable)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                let name = node_text(name_node, src).to_string();
                state.cursor = name_node.end_byte();
                match expression_taint(iterable, src, spec, policy, state) {
                    Some(info) => state.taint(name, bump_hops(info)),
                    None => state.clear(&name),
                }
            }
        }

        if node.kind() == "assignment_expression" {
            let Some(left) = node.child_by_field_name("left") else {
                return;
            };
            let Some(name) = assignment_target_name(left, src) else {
                return;
            };
            let Some(right) = node.child_by_field_name("right") else {
                return;
            };
            match expression_taint(right, src, spec, policy, state) {
                Some(info) => {
                    // A `$X += $INPUT` compound assignment builds a string on
                    // `$X`; treat it as a string-building relabel node so the
                    // target acquires the emitted label (e.g. `CONCAT`).
                    let info = if assignment_is_concat(node, src) {
                        apply_relabel(info, policy)
                    } else {
                        info
                    };
                    state.taint(name.to_string(), bump_hops(info));
                }
                // A clean value stored under a branch, loop or handler only
                // replaces the old one on some paths (`if (p == null) p = "";`),
                // so the name stays tainted. A straight-line reassignment
                // replaces it for good.
                None if is_unconditional(node, scope) => state.clear(name),
                None => {}
            }
        }
    });
}

/// True when `node` runs on every path through `scope`: none of its ancestors
/// below `scope` is a branch, loop, switch, ternary, short-circuit operand or
/// exception handler.
fn is_unconditional(node: Node<'_>, scope: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.id() == scope.id() {
            return true;
        }
        match n.kind() {
            "if_statement"
            | "for_statement"
            | "enhanced_for_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "switch_expression"
            | "switch_block_statement_group"
            | "switch_rule"
            | "ternary_expression"
            | "try_statement"
            | "try_with_resources_statement"
            | "binary_expression"
            | "catch_clause"
            | "lambda_expression" => return false,
            _ => {}
        }
        current = n.parent();
    }
    true
}

fn find_sinks(
    scope: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
    out: &mut Vec<TaintFinding>,
) {
    // Typed-assignment sinks (`(java.io.File $FILE) = ...`) are cheap to skip
    // when the rule has none: only build the local-variable declared-type map
    // (needed to resolve a bare `assignment_expression` LHS to its declared
    // type) when at least one such sink is present.
    let has_typed_assign = spec
        .sinks
        .iter()
        .any(|m| matches!(m, NodeMatcher::TypedAssignTarget { .. }));
    let local_types = if has_typed_assign {
        collect_local_var_types(scope, source)
    } else {
        HashMap::new()
    };
    let has_method_arg_sink = spec
        .sinks
        .iter()
        .any(|m| matches!(m, NodeMatcher::MethodArgSink { .. }));

    let has_typed_sink = spec.sinks.iter().any(|m| {
        matches!(
            m,
            NodeMatcher::TypedReceiverCall { .. } | NodeMatcher::TypedConstructorSink { .. }
        )
    });

    walk_scope_nodes(scope, source, &mut |node, src| {
        // Typed-assignment / declaration sinks fire on declaration and
        // assignment nodes, which the call-only walk below never inspects.
        if has_typed_assign {
            check_typed_assign_sink(node, src, spec, policy, state, &local_types, out);
        }

        // Positional-argument sinks (`setAttribute($NAME, $VALUE)` focus
        // `$VALUE`) fire only when the argument at the focused index is tainted,
        // which the any-argument sink path below cannot express.
        if has_method_arg_sink {
            check_method_arg_sinks(node, src, spec, policy, state, out);
        }

        if node.kind() == "return_statement" {
            guards::check_return_redirect(node, src, spec, policy, state, out);
            return;
        }
        if node.kind() != "method_invocation" && node.kind() != "object_creation_expression" {
            return;
        }
        if has_typed_sink {
            check_typed_sinks(node, src, spec, policy, state, out);
        }
        let Some(sink_description) = match_sink(node, src, spec) else {
            return;
        };
        let taint = if is_sql_text_method(node, src) {
            // JDBC and JPA take the statement text first; later arguments are
            // flags, column lists, result classes or bound values, never SQL.
            sql_text_argument_taint(node, src, spec, policy, state)
        } else {
            sink_argument_taint(node, src, spec, policy, state)
        }
        .or_else(|| read_object_receiver_taint(node, src, state));
        if let Some(info) = taint {
            // Flow-sensitive veto: the insensitive walk above cannot see a value
            // that was replaced or folded to a constant before this call.
            if crate::rules::java_flow::sink_args_safe_with(
                node,
                src,
                false,
                &[],
                trusted_helper_names(spec),
            ) {
                return;
            }
            // Taint-labels gating: when a `LabelPolicy` is active the sink fires
            // ONLY if the reaching value carries the required label (e.g.
            // `requires: CONCAT`). A value that reached the sink WITHOUT going
            // through a string-building relabel carries only the source label
            // and is correctly rejected — the precision that taint-labels exist
            // for (see `docs/parity/taint-labels-design.md`).
            if let Some(p) = policy {
                let labels = info.labels.clone().unwrap_or_default();
                if !p.sink_requires.eval(&labels) {
                    return;
                }
            }
            out.push(taint_finding_for_node(node, info, sink_description));
        }
    });
}

/// Fire a [`NodeMatcher::TypedAssignTarget`] sink (`(java.io.File $FILE) = ...`)
/// when `node` is a declaration or assignment whose LHS is a variable of the
/// required declared type AND whose RHS carries taint.
///
/// Two node shapes are handled:
/// - `variable_declarator` (`File f = <rhs>`): the declared type is read off
///   the owning `local_variable_declaration`.
/// - `assignment_expression` (`f = <rhs>`): the LHS is a bare identifier, so
///   its declared type is resolved through `local_types` (built once per scope
///   from the local declarations). A target with no known declared type is
///   skipped (no over-match).
///
/// Faithful by construction: the sink requires BOTH the type match AND a
/// tainted RHS, so a literal RHS or a wrong-type LHS is silent.
fn check_typed_assign_sink(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
    local_types: &HashMap<String, String>,
    out: &mut Vec<TaintFinding>,
) {
    let (decl_type, rhs) = match node.kind() {
        "variable_declarator" => {
            let Some(value) = node.child_by_field_name("value") else {
                return;
            };
            let Some(ty) = local_declarator_type(node, source) else {
                return;
            };
            (ty.to_string(), value)
        }
        "assignment_expression" => {
            let Some(left) = node.child_by_field_name("left") else {
                return;
            };
            let Some(name) = assignment_target_name(left, source) else {
                return;
            };
            let Some(ty) = local_types.get(name) else {
                return;
            };
            let Some(right) = node.child_by_field_name("right") else {
                return;
            };
            (ty.clone(), right)
        }
        _ => return,
    };

    let Some(sink_description) = typed_assign_sink_description(spec, &decl_type) else {
        return;
    };
    // The RHS must carry taint — this is what keeps the sink from firing on
    // every `File f = <literal>` / `x = y`.
    let Some(info) = expression_taint(rhs, source, spec, policy, state) else {
        return;
    };
    if let Some(p) = policy {
        let labels = info.labels.clone().unwrap_or_default();
        if !p.sink_requires.eval(&labels) {
            return;
        }
    }
    out.push(taint_finding_for_node(node, info, sink_description));
}

/// Fire a [`NodeMatcher::MethodArgSink`] sink when `node` is a call to one of
/// the matcher's `methods` AND the argument at the focused `arg_index` carries
/// taint — the positional-`focus-metavariable` sink
/// `request.getSession().setAttribute($NAME, $VALUE)` (focus `$VALUE`).
///
/// Faithful by construction: only the argument at `arg_index` is checked, so a
/// tainted argument at any OTHER position (e.g. a tainted session KEY at index
/// 0) does NOT fire. The receiver context is a droppable narrowing (see the
/// matcher docs), so the sink is bounded by the method-name set and the focused
/// argument position.
fn check_method_arg_sinks(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
    out: &mut Vec<TaintFinding>,
) {
    if node.kind() != "method_invocation" {
        return;
    }
    let Some(method) = call_method_name(node, source) else {
        return;
    };
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut cursor = args.walk();
    let arg_nodes: Vec<Node<'_>> = args.named_children(&mut cursor).collect();

    for matcher in &spec.sinks {
        let NodeMatcher::MethodArgSink {
            methods,
            arg_index,
            description,
        } = matcher
        else {
            continue;
        };
        if !methods.iter().any(|m| m == method) {
            continue;
        }
        let Some(arg) = arg_nodes.get(*arg_index) else {
            continue;
        };
        let Some(info) = expression_taint(*arg, source, spec, policy, state) else {
            continue;
        };
        if let Some(p) = policy {
            let labels = info.labels.clone().unwrap_or_default();
            if !p.sink_requires.eval(&labels) {
                continue;
            }
        }
        out.push(taint_finding_for_node(node, info, description.clone()));
    }
}

/// Fire the [`NodeMatcher::TypedReceiverCall`] and
/// [`NodeMatcher::TypedConstructorSink`] sinks. Only the argument positions the
/// matcher lists are inspected, so a parameterised call whose SQL text, LDAP
/// filter or XPath expression is constant stays silent even when the values
/// bound to it come from the request.
fn check_typed_sinks(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
    out: &mut Vec<TaintFinding>,
) {
    let Some(args) = call_arguments(node) else {
        return;
    };
    let mut cursor = args.walk();
    let arg_nodes: Vec<Node<'_>> = args.named_children(&mut cursor).collect();
    for matcher in &spec.sinks {
        let (indices, fixed_program_safe, description) = match matcher {
            NodeMatcher::TypedReceiverCall {
                receiver_types,
                receiver_hints,
                methods,
                arg_indices,
                fixed_program_safe,
                description,
            } if node.kind() == "method_invocation"
                && typed_call_matches(node, source, receiver_types, receiver_hints, methods) =>
            {
                (arg_indices, *fixed_program_safe, description)
            }
            NodeMatcher::TypedConstructorSink {
                type_names,
                arg_indices,
                fixed_program_safe,
                description,
            } if node.kind() == "object_creation_expression"
                && object_creation_type(node, source)
                    .map(type_final_segment)
                    .is_some_and(|ty| type_names.iter().any(|n| n == ty)) =>
            {
                (arg_indices, *fixed_program_safe, description)
            }
            _ => continue,
        };
        let selected: Vec<usize> = if indices.is_empty() {
            (0..arg_nodes.len()).collect()
        } else {
            indices
                .iter()
                .copied()
                .filter(|i| *i < arg_nodes.len())
                .collect()
        };
        let Some(info) = selected
            .iter()
            .find_map(|i| expression_taint(arg_nodes[*i], source, spec, policy, state))
        else {
            continue;
        };
        let fixed_program = fixed_program_safe
            && (arg_nodes.len() == 1 && has_fixed_program(arg_nodes[0], source)
                || node.kind() == "object_creation_expression"
                    && arg_nodes.len() > 1
                    && has_fixed_program(arg_nodes[0], source));
        // A `new File(..)` handed straight to another path sink is reported once,
        // at the outer constructor that opens the file.
        if node.kind() == "object_creation_expression"
            && is_wrapped_by_typed_sink(node, source, spec)
        {
            continue;
        }
        if !guards::sink_allowed(node, source, spec, state, description, args) {
            continue;
        }
        // The XSS writer sink is the one place HTML encoders are sanitisers, for the flow veto
        // as well as for the taint walk: it follows the value through helper methods and inner
        // classes, which the walk above does not, so an encoder applied in a helper still
        // counts.
        if crate::rules::java_flow::sink_args_safe_with(
            node,
            source,
            guards::is_xss_sink(description),
            &selected,
            trusted_helper_names(spec),
        ) {
            continue;
        }
        if let Some(p) = policy {
            let labels = info.labels.clone().unwrap_or_default();
            if !p.sink_requires.eval(&labels) {
                continue;
            }
        }
        // Mitigation that dominates the sink (SpEL context, JNDI name check).
        if guards::sink_is_guarded(node, source, description) {
            continue;
        }
        let mut finding = taint_finding_for_node(node, info, description.clone());
        if fixed_program {
            finding.rule_id_hint = Some(ARGUMENT_INJECTION_RULE.to_string());
        }
        out.push(finding);
        return;
    }
}

/// Which helper calls the flow-sensitive veto may trust for `spec`: only when
/// every source is a named call, a typed receiver call, a parameter or a typed
/// variable (request getters, `System.getenv`, annotated parameters). Sources
/// that name arbitrary calls or provenance cannot be told apart from a helper,
/// so for those no helper is trusted. The names of the spec's own source calls
/// are always excluded.
fn trusted_helper_names(spec: &TaintSpec) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for source in &spec.sources {
        match source {
            NodeMatcher::Call { canonical, .. } => names.push(
                canonical
                    .rsplit('.')
                    .next()
                    .unwrap_or(canonical)
                    .to_string(),
            ),
            NodeMatcher::TypedReceiverCall { methods, .. } => names.extend(methods.clone()),
            NodeMatcher::ParamName { .. } | NodeMatcher::TypedName { .. } => {}
            _ => return None,
        }
    }
    Some(names)
}

/// True when `node` (an object creation) is itself an argument of another
/// `new T(..)` that is also a typed constructor sink.
fn is_wrapped_by_typed_sink(node: Node<'_>, source: &str, spec: &TaintSpec) -> bool {
    let Some(args) = node.parent().filter(|p| p.kind() == "argument_list") else {
        return false;
    };
    let Some(outer) = args
        .parent()
        .filter(|p| p.kind() == "object_creation_expression")
    else {
        return false;
    };
    let Some(ty) = object_creation_type(outer, source).map(type_final_segment) else {
        return false;
    };
    spec.sinks.iter().any(|m| {
        matches!(m, NodeMatcher::TypedConstructorSink { type_names, .. }
            if type_names.iter().any(|n| n == ty))
    })
}

/// Programs that interpret a command string or script. A fixed program that is
/// one of these still lets a tainted argument inject commands.
const SHELL_LIKE_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "ash",
    "busybox",
    "cmd",
    "powershell",
    "pwsh",
    "env",
    "sudo",
    "su",
    "xargs",
    "nohup",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "lua",
    "awk",
    "gawk",
    "osascript",
    "wscript",
    "cscript",
    "java",
    "ssh",
    "eval",
    "exec",
    "start",
];

/// True when the single command argument is an inline array or list whose first
/// element, the program, is a string literal naming something other than a
/// shell or interpreter (`new String[] { "ls", arg }`, `List.of("ls", arg)`),
/// or when it is itself such a literal followed by plain arguments.
fn has_fixed_program(arg: Node<'_>, source: &str) -> bool {
    let first = match arg.kind() {
        "array_creation_expression" => arg
            .children(&mut arg.walk())
            .find(|c| c.kind() == "array_initializer")
            .and_then(|init| init.named_child(0)),
        "method_invocation" => {
            let name = call_method_name(arg, source).unwrap_or("");
            let recv = call_receiver_text(arg, source).unwrap_or("");
            let recv = recv.rsplit('.').next().unwrap_or(recv);
            if matches!((recv, name), ("Arrays", "asList") | ("List", "of")) {
                call_arguments(arg).and_then(|a| a.named_child(0))
            } else {
                None
            }
        }
        "string_literal" => Some(arg),
        _ => None,
    };
    let Some(first) = first.filter(|f| f.kind() == "string_literal") else {
        return false;
    };
    let text = node_text(first, source).trim_matches('"');
    if text.is_empty() || text.contains(char::is_whitespace) {
        return false;
    }
    let base = text
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(text)
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    let base = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    !SHELL_LIKE_PROGRAMS.contains(&base)
}

/// True when `node` is a method call whose name is in `methods` and whose
/// receiver is either of one of `types` (see [`receiver_type`]) or contains one
/// of the lowercase `hints`. Empty `types` and `hints` match any receiver.
fn typed_call_matches(
    node: Node<'_>,
    source: &str,
    types: &[String],
    hints: &[String],
    methods: &[String],
) -> bool {
    let Some(method) = call_method_name(node, source) else {
        return false;
    };
    if !methods.iter().any(|m| m == method) {
        return false;
    }
    if types.is_empty() && hints.is_empty() {
        return true;
    }
    let Some(receiver) = node.child_by_field_name("object") else {
        return false;
    };
    let lower = node_text(receiver, source).to_ascii_lowercase();
    if hints.iter().any(|h| lower.contains(h.as_str())) {
        return true;
    }
    receiver_type(receiver, source).is_some_and(|ty| types.contains(&ty))
}

/// Best-effort static type of a receiver expression: the declared type of a
/// variable, parameter or field, the type of a `new T(..)` or cast, a static
/// `Type.method()` receiver, or the result of a few well-known factories.
fn receiver_type(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => {
            let name = node_text(node, source);
            declared_type_of(node, name, source).or_else(|| {
                name.chars()
                    .next()
                    .filter(|c| c.is_uppercase())
                    .map(|_| name.to_string())
            })
        }
        "field_access" => {
            let obj = node.child_by_field_name("object")?;
            let field = node.child_by_field_name("field")?;
            let field_name = node_text(field, source);
            if obj.kind() == "this" {
                return declared_type_of(node, field_name, source);
            }
            // `java.nio.file.Files` written as a qualified name.
            field_name
                .chars()
                .next()
                .filter(|c| c.is_uppercase())
                .map(|_| field_name.to_string())
        }
        "scoped_identifier" => node_text(node, source)
            .rsplit('.')
            .next()
            .map(str::to_string),
        "object_creation_expression" => object_creation_type(node, source)
            .map(type_final_segment)
            .map(str::to_string),
        "parenthesized_expression" => node
            .named_child(0)
            .and_then(|inner| receiver_type(inner, source)),
        "cast_expression" => node
            .child_by_field_name("type")
            .map(|t| type_final_segment(node_text(t, source)).to_string()),
        "method_invocation" => {
            let name = call_method_name(node, source)?;
            match name {
                "getRuntime" => Some("Runtime".to_string()),
                "newXPath" => Some("XPath".to_string()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The declared type (final segment) of the variable `name` as seen from
/// `from`: nearest enclosing parameter, local, resource, loop variable or field.
fn declared_type_of(from: Node<'_>, name: &str, source: &str) -> Option<String> {
    let mut current = from.parent();
    while let Some(scope) = current {
        let mut cursor = scope.walk();
        for child in scope.named_children(&mut cursor) {
            match child.kind() {
                "local_variable_declaration" | "field_declaration" => {
                    let mut c = child.walk();
                    let declares = child.children(&mut c).any(|d| {
                        d.kind() == "variable_declarator"
                            && d.child_by_field_name("name")
                                .is_some_and(|n| node_text(n, source) == name)
                    });
                    if declares {
                        if let Some(ty) = child.child_by_field_name("type") {
                            let text = node_text(ty, source);
                            if text != "var" {
                                return Some(type_final_segment(text).to_string());
                            }
                            // `var x = new T(..)`
                            let mut c2 = child.walk();
                            let init = child
                                .children(&mut c2)
                                .filter(|d| d.kind() == "variable_declarator")
                                .find_map(|d| d.child_by_field_name("value"));
                            return init.and_then(|v| receiver_type(v, source));
                        }
                    }
                }
                "formal_parameters" => {
                    let mut c = child.walk();
                    for p in child.named_children(&mut c) {
                        if formal_parameter_name(p, source) == Some(name) {
                            return formal_parameter_type(p, source)
                                .map(|t| type_final_segment(t).to_string());
                        }
                    }
                }
                "resource" | "catch_formal_parameter"
                    if child
                        .child_by_field_name("name")
                        .is_some_and(|n| node_text(n, source) == name) =>
                {
                    return child
                        .child_by_field_name("type")
                        .map(|t| type_final_segment(node_text(t, source)).to_string());
                }
                _ => {}
            }
        }
        if scope.kind() == "enhanced_for_statement"
            && scope
                .child_by_field_name("name")
                .is_some_and(|n| node_text(n, source) == name)
        {
            return scope
                .child_by_field_name("type")
                .map(|t| type_final_segment(node_text(t, source)).to_string());
        }
        current = scope.parent();
    }
    None
}

/// Build a map from local-variable name to its declared type text for every
/// `local_variable_declaration` inside `scope`. Used to resolve the declared
/// type of a bare `assignment_expression` LHS (`f = ...`) against a
/// [`NodeMatcher::TypedAssignTarget`] sink.
fn collect_local_var_types(scope: Node<'_>, source: &str) -> HashMap<String, String> {
    let mut types = HashMap::new();
    walk_scope_nodes(scope, source, &mut |node, src| {
        if node.kind() != "local_variable_declaration" {
            return;
        }
        let Some(ty) = node.child_by_field_name("type").map(|t| node_text(t, src)) else {
            return;
        };
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() != "variable_declarator" {
                continue;
            }
            if let Some(name) = child.child_by_field_name("name") {
                types.insert(node_text(name, src).to_string(), ty.to_string());
            }
        }
    });
    types
}

/// If `decl_type` matches a [`NodeMatcher::TypedAssignTarget`] sink in `spec`
/// (by final `.`-segment, so both `File` and `java.io.File` match `File`),
/// return that sink's description.
fn typed_assign_sink_description(spec: &TaintSpec, decl_type: &str) -> Option<String> {
    let seg = type_final_segment(decl_type);
    spec.sinks.iter().find_map(|matcher| match matcher {
        NodeMatcher::TypedAssignTarget {
            type_name,
            description,
        } if type_name == seg => Some(description.clone()),
        _ => None,
    })
}

thread_local! {
    /// Per-node memo for one top-level `expression_taint` evaluation. The
    /// recursive scan visits shared sub-expressions several times per level,
    /// which is exponential on deep call chains; within one top-level call the
    /// spec, state and tree are fixed, so results are keyed by node id.
    static EXPR_MEMO: RefCell<(usize, HashMap<usize, Option<TaintInfo>>)> =
        RefCell::new((0, HashMap::new()));
}

fn expression_taint(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
) -> Option<TaintInfo> {
    let key = node.id();
    let cached = EXPR_MEMO.with(|m| {
        let mut m = m.borrow_mut();
        let hit = m.1.get(&key).cloned();
        if hit.is_none() {
            m.0 += 1;
        }
        hit
    });
    if let Some(hit) = cached {
        return hit;
    }
    let result = expression_taint_uncached(node, source, spec, policy, state);
    EXPR_MEMO.with(|m| {
        let mut m = m.borrow_mut();
        m.0 -= 1;
        m.1.insert(key, result.clone());
        if m.0 == 0 {
            m.1.clear();
        }
    });
    result
}

fn expression_taint_uncached(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
) -> Option<TaintInfo> {
    let info = expression_taint_core(node, source, spec, policy, state)?;
    // Conditional relabel: for each policy `Relabel`, a value that carries its
    // `from` label and flows through a string-building node (`+`,
    // `String.format`, `.concat`, `.append`, `new StringBuilder(...)`)
    // additionally acquires the `to` label (e.g. `INPUT → CONCAT`). With no
    // policy it is a no-op.
    Some(relabel_through(node, source, info, policy))
}

fn expression_taint_core(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
) -> Option<TaintInfo> {
    let text = node_text(node, source);
    if let Some(info) = state.info_at(text, node) {
        return Some(info.clone());
    }

    if node.kind() == "identifier" {
        return None;
    }

    if is_sanitizer_call(node, source, spec) {
        return None;
    }

    if let Some(description) = classify_source_expr(node, source, spec) {
        return Some(TaintInfo {
            description,
            line: node.start_position().row + 1,
            hops: 0,
            labels: source_labels(policy),
        });
    }

    if node.kind() == "method_invocation" {
        if let Some(receiver) = node.child_by_field_name("object") {
            if let Some(info) = expression_taint(receiver, source, spec, policy, state) {
                return Some(bump_hops(info));
            }
        }
    }

    if let Some(args) = call_arguments(node) {
        if let Some(info) = expression_taint(args, source, spec, policy, state) {
            return Some(bump_hops(info));
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(info) = expression_taint(child, source, spec, policy, state) {
            return Some(info);
        }
    }
    None
}

// ─── Taint-labels helpers (Semgrep advanced taint, `CONCAT`-family slice) ──

/// The label set a freshly-seeded primary source carries under `policy`:
/// `Some({source_label})` when a policy is active, else `None` (the historical
/// unlabeled behavior).
fn source_labels(policy: Option<&LabelPolicy>) -> Option<BTreeSet<String>> {
    policy.map(|p| {
        let mut set = BTreeSet::new();
        set.insert(p.source_label.clone());
        set
    })
}

/// For each of the policy's [`Relabel`](crate::rules::taint_engine::Relabel)s,
/// add its `to` label to `info` when `info` already carries the `from` label.
/// No-op without a policy or without a matching trigger label.
fn apply_relabel(mut info: TaintInfo, policy: Option<&LabelPolicy>) -> TaintInfo {
    if let Some(p) = policy {
        let additions: Vec<String> = p
            .relabels
            .iter()
            .filter(|r| info.labels.as_ref().is_some_and(|ls| ls.contains(&r.from)))
            .map(|r| r.to.clone())
            .collect();
        if !additions.is_empty() {
            let set = info.labels.get_or_insert_with(BTreeSet::new);
            for a in additions {
                set.insert(a);
            }
        }
    }
    info
}

/// Apply the string-building relabel to `info` when `node` is a string-building
/// node (`+` binary, `String.format`/`String.join`/`.concat`/`.append` call, or
/// a `new StringBuilder(...)`/`new StringBuffer(...)` construction).
fn relabel_through(
    node: Node<'_>,
    source: &str,
    info: TaintInfo,
    policy: Option<&LabelPolicy>,
) -> TaintInfo {
    if policy.is_some() && is_string_building_node(node, source) {
        apply_relabel(info, policy)
    } else {
        info
    }
}

/// True when `node` is a Java string-building expression: a `+` concatenation,
/// a `String.format`/`String.join`/`.concat`/`.append` call, or a
/// `new StringBuilder(...)` / `new StringBuffer(...)` construction. These are
/// exactly the shapes the `CONCAT`-family relabel source/propagator enumerates.
fn is_string_building_node(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "binary_expression" => {
            node.child_by_field_name("operator")
                .map(|op| node_text(op, source))
                == Some("+")
        }
        "method_invocation" => matches!(
            call_method_name(node, source),
            Some("format" | "join" | "concat" | "append")
        ),
        "object_creation_expression" => object_creation_type(node, source)
            .map(type_final_segment)
            .is_some_and(|ty| ty == "StringBuilder" || ty == "StringBuffer"),
        _ => false,
    }
}

/// True when `node` is a `$X += ...` compound-assignment (string-building on
/// the target).
fn assignment_is_concat(node: Node<'_>, source: &str) -> bool {
    node.child_by_field_name("operator")
        .map(|op| node_text(op, source))
        == Some("+=")
}

fn classify_source_expr(node: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    if node.kind() != "method_invocation" {
        return None;
    }
    let method = call_method_name(node, source)?;
    let receiver = call_receiver_text(node, source)?;

    // Receiver-provenance source `$MD.digest(...)` where `$MD` was initialized by
    // `MessageDigest.getInstance("MD5")` (the `md5-used-as-password` rule). The
    // `.digest()` call on an MD5-provenance receiver is the taint origin; a
    // receiver initialized with a strong algorithm (`"SHA-256"`) does NOT match,
    // so the digest bytes stay clean.
    for matcher in &spec.sources {
        if let NodeMatcher::ReceiverProvenanceCall {
            init_receiver,
            init_method,
            init_arg,
            method: call_method,
            description,
        } = matcher
        {
            if method == call_method
                && receiver_has_init_provenance(
                    node,
                    receiver,
                    init_receiver,
                    init_method,
                    init_arg,
                    source,
                )
            {
                return Some(description.clone());
            }
        }
    }

    spec.sources.iter().find_map(|matcher| match matcher {
        NodeMatcher::Call {
            canonical,
            description,
        } if match_java_method_canonical(canonical, receiver, method) => Some(description.clone()),
        NodeMatcher::TypedReceiverCall {
            receiver_types,
            receiver_hints,
            methods,
            description,
            ..
        } if typed_call_matches(node, source, receiver_types, receiver_hints, methods) => {
            Some(description.clone())
        }
        _ => None,
    })
}

/// The nearest enclosing method/constructor/lambda scope of `node`, found by
/// climbing the parent chain. `None` when `node` has no scope ancestor.
fn enclosing_scope(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(n) = current {
        if is_scope_node(n.kind()) {
            return Some(n);
        }
        current = n.parent();
    }
    None
}

/// True when the plain-identifier `receiver` variable is declared in `node`'s
/// enclosing scope with an initializer call
/// `init_receiver.init_method("init_arg")` — the provenance link the
/// `ReceiverProvenanceCall` source requires. The `init_arg` string literal is
/// the discriminator (MD5 vs a strong algorithm), and both the init receiver
/// (matched by final `.`-segment) and the first string-literal argument must
/// match exactly.
fn receiver_has_init_provenance(
    node: Node<'_>,
    receiver: &str,
    init_receiver: &str,
    init_method: &str,
    init_arg: &str,
    source: &str,
) -> bool {
    // A dotted or expression receiver (`a.b.digest()`) is not a plain local
    // variable and cannot carry a tracked initializer.
    if !is_plain_identifier(receiver) {
        return false;
    }
    let Some(scope) = enclosing_scope(node) else {
        return false;
    };
    let body = find_scope_body(scope).unwrap_or(scope);
    let mut found = false;
    walk_scope_nodes(body, source, &mut |n, src| {
        if found || n.kind() != "variable_declarator" {
            return;
        }
        let Some(name_node) = n.child_by_field_name("name") else {
            return;
        };
        if node_text(name_node, src) != receiver {
            return;
        }
        let Some(value) = n.child_by_field_name("value") else {
            return;
        };
        if init_call_matches(value, init_receiver, init_method, init_arg, src) {
            found = true;
        }
    });
    found
}

/// True when `node` is a call `init_receiver.init_method(...)` whose first
/// string-literal argument (quotes stripped) equals `init_arg`. The receiver is
/// matched by its final `.`-segment so both `MessageDigest.getInstance(...)` and
/// `java.security.MessageDigest.getInstance(...)` match `MessageDigest`.
fn init_call_matches(
    node: Node<'_>,
    init_receiver: &str,
    init_method: &str,
    init_arg: &str,
    source: &str,
) -> bool {
    if node.kind() != "method_invocation" {
        return false;
    }
    if call_method_name(node, source) != Some(init_method) {
        return false;
    }
    let Some(receiver) = call_receiver_text(node, source) else {
        return false;
    };
    if type_final_segment(receiver) != init_receiver {
        return false;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    for arg in args.named_children(&mut cursor) {
        if arg.kind() == "string_literal" {
            let text = node_text(arg, source);
            let inner = text
                .strip_prefix('"')
                .and_then(|t| t.strip_suffix('"'))
                .unwrap_or(text);
            return inner == init_arg;
        }
    }
    false
}

/// True when `s` is a single plain Java identifier (no dots, no call/index
/// punctuation) — a local variable name that can carry a tracked initializer.
fn is_plain_identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('.')
        && !s.contains('(')
        && !s.contains('[')
        && s.chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

fn is_sanitizer_call(node: Node<'_>, source: &str, spec: &TaintSpec) -> bool {
    spec.sanitizers.iter().any(|matcher| {
        if matcher.description() == guards::CRLF_NEUTRALISER {
            guards::is_crlf_neutraliser(node, source)
        } else if matcher.description() == guards::NUMERIC_ACCESSOR {
            guards::is_numeric_accessor(node, source)
        } else {
            matcher_matches_call(matcher, node, source)
                && html_encoder_call_is_library(matcher, node, source, spec)
        }
    })
}

/// An HTML-encoder sanitiser (`Encode.*`, `StringEscapeUtils.*`, `HtmlUtils.*`) matches its
/// receiver loosely (`com.acme.web.Encode` contains `Encode`). For the reflected-XSS spec the
/// walk never cleans a value with one: the flow veto at the sink knows the imports and the
/// project index and decides whether the encoder is the real library, so a project class of
/// that name, or one in a library's package, is judged by its body there. For the other specs
/// the receiver must be the real library by name (`guards::html_encoder_receiver_is_library`).
fn html_encoder_call_is_library(
    matcher: &NodeMatcher,
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
) -> bool {
    let NodeMatcher::Call { canonical, .. } = matcher else {
        return true;
    };
    let is_encoder = canonical
        .split('.')
        .next()
        .is_some_and(|t| matches!(t, "Encode" | "StringEscapeUtils" | "HtmlUtils"));
    if !is_encoder || node.kind() != "method_invocation" {
        return true;
    }
    if spec
        .sinks
        .iter()
        .any(|s| guards::is_xss_sink(s.description()))
    {
        return false;
    }
    call_receiver_text(node, source)
        .is_none_or(|r| guards::html_encoder_receiver_is_library(r, source))
}

pub(crate) fn xxe_creation_unhardened(creation: Node<'_>, source: &str) -> bool {
    guards::xxe_creation_unhardened(creation, source)
}

/// A `.load(...)` call that deserializes YAML: the receiver is named like a YAML object
/// (`yaml`, `snakeYaml`, `new Yaml()`), or is a variable, field or parameter declared with a type
/// named `Yaml` anywhere in the file. `Properties.load`, `ServiceLoader.load`, `Config.load` and
/// the like are not sinks.
pub(crate) fn is_plausible_yaml_load(node: Node<'_>, source: &str) -> bool {
    if call_arguments(node).map_or(0, |args| args.named_child_count()) == 0 {
        return false;
    }
    let Some(receiver) = call_receiver_text(node, source) else {
        return false;
    };
    let receiver = receiver.trim();
    if receiver.to_ascii_lowercase().contains("yaml") {
        return true;
    }
    if !receiver
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    {
        return false;
    }
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "local_variable_declaration" | "field_declaration" => {
                let yaml_typed = n
                    .child_by_field_name("type")
                    .is_some_and(|t| node_text(t, source).trim_end().ends_with("Yaml"));
                if yaml_typed {
                    let mut cursor = n.walk();
                    let named = n.children(&mut cursor).any(|d| {
                        d.kind() == "variable_declarator"
                            && d.child_by_field_name("name")
                                .is_some_and(|name| node_text(name, source) == receiver)
                    });
                    if named {
                        return true;
                    }
                }
            }
            "formal_parameter"
                if n.child_by_field_name("type")
                    .is_some_and(|t| node_text(t, source).trim_end().ends_with("Yaml"))
                    && n.child_by_field_name("name")
                        .is_some_and(|name| node_text(name, source) == receiver) =>
            {
                return true;
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    false
}

/// `RestTemplate.exchange(url, method, entity, type, ...)` takes at least three arguments; the
/// reactive `WebClient.exchange()` and `Exchanger.exchange(x)` do not carry a URL.
fn is_plausible_rest_exchange(node: Node<'_>) -> bool {
    call_arguments(node).map_or(0, |args| args.named_child_count()) >= 3
}

fn match_sink(node: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    spec.sinks.iter().find_map(|matcher| {
        if matcher_matches_call(matcher, node, source) {
            Some(matcher.description().to_string())
        } else {
            None
        }
    })
}

fn matcher_matches_call(matcher: &NodeMatcher, node: Node<'_>, source: &str) -> bool {
    match matcher {
        NodeMatcher::MethodName { method, .. } => {
            node.kind() == "method_invocation"
                && call_method_name(node, source).is_some_and(|actual| actual == method)
                && (method != "execute" || is_plausible_jdbc_execute(node, source))
                && (!matches!(method.as_str(), "load" | "loadAs")
                    || (is_plausible_yaml_load(node, source)
                        && !crate::rules::java_deser::yaml_receiver_is_safe(node, source)))
                && (method != "exchange" || is_plausible_rest_exchange(node))
        }
        NodeMatcher::Call { canonical, .. } if node.kind() == "method_invocation" => {
            let Some(method) = call_method_name(node, source) else {
                return false;
            };
            let Some(receiver) = call_receiver_text(node, source) else {
                return false;
            };
            match_java_method_canonical(canonical, receiver, method)
        }
        NodeMatcher::Call { canonical, .. } if node.kind() == "object_creation_expression" => {
            object_creation_type(node, source).is_some_and(|actual| {
                actual == canonical || type_final_segment(actual) == canonical
            })
        }
        // Any-receiver method-name regex sink `$OBJ.$M(...)` + `metavariable-regex`
        // pinning `$M` (e.g. the `formatted-sql-string` SQL-exec methods). The
        // receiver type (`Statement`, `PreparedStatement`, …) is a droppable
        // narrowing; the method-name regex is what bounds the match.
        NodeMatcher::MethodNameRegex { regex, .. } => {
            node.kind() == "method_invocation"
                && call_method_name(node, source).is_some_and(|m| regex.is_match(m))
        }
        // Bare-metavar callee regex sink `$F(...)` + `metavariable-regex` pinning
        // `$F` — matched against the full callee text.
        NodeMatcher::CallRegex { regex, .. } if node.kind() == "method_invocation" => {
            call_full_callee_text(node, source).is_some_and(|c| regex.is_match(&c))
        }
        // Any-method call on a concrete root receiver `recv.$M(...)`.
        NodeMatcher::ReceiverCall { receiver, .. } if node.kind() == "method_invocation" => {
            call_receiver_text(node, source)
                .is_some_and(|r| r.split('.').next().unwrap_or(r) == receiver)
        }
        _ => false,
    }
}

/// The full callee text of a method invocation (`receiver.method` or bare
/// `method`), used to test a `CallRegex` sink against the whole callee.
fn call_full_callee_text(node: Node<'_>, source: &str) -> Option<String> {
    let method = call_method_name(node, source)?;
    match call_receiver_text(node, source) {
        Some(recv) => Some(format!("{recv}.{method}")),
        None => Some(method.to_string()),
    }
}

fn match_java_method_canonical(canonical: &str, receiver: &str, method: &str) -> bool {
    let Some((expected_receiver, expected_method)) = canonical.rsplit_once('.') else {
        return false;
    };
    if method != expected_method {
        return false;
    }
    let receiver_lower = receiver.to_ascii_lowercase();
    let expected_lower = expected_receiver.to_ascii_lowercase();
    receiver_lower.contains(&expected_lower)
        || (expected_lower == "request" && receiver_lower.contains("request"))
        || (expected_lower == "runtime" && receiver_lower.contains("runtime"))
}

fn sink_argument_taint(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
) -> Option<TaintInfo> {
    call_arguments(node).and_then(|args| expression_taint(args, source, spec, policy, state))
}

fn read_object_receiver_taint(
    node: Node<'_>,
    source: &str,
    state: &TaintState,
) -> Option<TaintInfo> {
    if node.kind() != "method_invocation" {
        return None;
    }
    if !matches!(
        call_method_name(node, source),
        Some("readObject" | "readUnshared")
    ) {
        return None;
    }
    let receiver = node.child_by_field_name("object")?;
    expression_taint_without_sources(receiver, source, state)
}

fn expression_taint_without_sources(
    node: Node<'_>,
    source: &str,
    state: &TaintState,
) -> Option<TaintInfo> {
    let text = node_text(node, source);
    if let Some(info) = state.info_at(text, node) {
        return Some(info.clone());
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(info) = expression_taint_without_sources(child, source, state) {
            return Some(info);
        }
    }
    None
}

fn bump_hops(mut info: TaintInfo) -> TaintInfo {
    info.hops = info.hops.saturating_add(1);
    info
}

fn taint_finding_for_node(
    node: Node<'_>,
    source_info: TaintInfo,
    sink_description: String,
) -> TaintFinding {
    let start = node.start_position();
    let end = node.end_position();
    TaintFinding {
        sink_start_byte: node.start_byte(),
        sink_end_byte: node.end_byte(),
        sink_line: start.row + 1,
        sink_column: start.column + 1,
        sink_end_line: end.row + 1,
        sink_end_column: end.column + 1,
        source_description: source_info.description,
        sink_description,
        source_line: source_info.line,
        source_range: None,
        rule_id_hint: None,
        hops: source_info.hops.max(1),
    }
}

fn walk_scope_nodes(scope: Node<'_>, source: &str, visitor: &mut impl FnMut(Node<'_>, &str)) {
    walk_taint_scope_nodes(scope, source, is_scope_node, visitor);
}

fn is_scope_node(kind: &str) -> bool {
    matches!(
        kind,
        "method_declaration" | "constructor_declaration" | "lambda_expression"
    )
}

fn scope_parameter_nodes<'a>(scope_node: Node<'a>) -> Vec<Node<'a>> {
    if let Some(parameters) = scope_node.child_by_field_name("parameters") {
        return direct_formal_parameters(parameters);
    }

    let mut params = Vec::new();
    let mut cursor = scope_node.walk();
    for child in scope_node.children(&mut cursor) {
        match child.kind() {
            "formal_parameter" | "spread_parameter" => params.push(child),
            "formal_parameters" | "inferred_parameters" => {
                params.extend(direct_formal_parameters(child));
            }
            _ => {}
        }
    }
    params
}

fn direct_formal_parameters<'a>(parameters: Node<'a>) -> Vec<Node<'a>> {
    let mut params = Vec::new();
    let mut cursor = parameters.walk();
    for child in parameters.children(&mut cursor) {
        match child.kind() {
            "formal_parameter" | "spread_parameter" => params.push(child),
            "formal_parameters" | "inferred_parameters" => {
                params.extend(direct_formal_parameters(child));
            }
            _ => {}
        }
    }
    params
}

fn find_scope_body(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("body").or_else(|| {
        let mut cursor = node.walk();
        let body = node
            .children(&mut cursor)
            .find(|child| child.kind() == "block");
        body
    })
}

fn call_method_name<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "method_invocation" {
        return None;
    }
    node.child_by_field_name("name")
        .map(|name| node_text(name, source))
}

fn call_receiver_text<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "method_invocation" {
        return None;
    }
    node.child_by_field_name("object")
        .map(|object| node_text(object, source))
}

fn object_creation_type<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "object_creation_expression" {
        return None;
    }
    node.child_by_field_name("type")
        .map(|ty| node_text(ty, source))
}

fn call_arguments(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "method_invocation" && node.kind() != "object_creation_expression" {
        return None;
    }
    node.child_by_field_name("arguments")
}

fn assignment_target_name<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    match node.kind() {
        "identifier" | "field_access" => Some(node_text(node, source)),
        _ => None,
    }
}

fn formal_parameter_name<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if let Some(name) = node.child_by_field_name("name") {
        return Some(node_text(name, source));
    }
    let mut last_identifier = None;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "identifier" {
            last_identifier = Some(node_text(child, source));
        }
    }
    last_identifier
}

/// The declared type text of a `formal_parameter` / `spread_parameter`, e.g.
/// `HttpServletRequest`, `javax.servlet.http.HttpServletRequest`, `String[]`.
fn formal_parameter_type<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    node.child_by_field_name("type")
        .map(|ty| node_text(ty, source))
}

/// The declared type text of the `local_variable_declaration` that owns a
/// `variable_declarator`, or `None` when the declarator is not a local (e.g.
/// a field). Used to seed typed-metavariable sources on locals.
fn local_declarator_type<'a>(declarator: Node<'a>, source: &'a str) -> Option<&'a str> {
    let parent = declarator.parent()?;
    if parent.kind() != "local_variable_declaration" {
        return None;
    }
    parent
        .child_by_field_name("type")
        .map(|ty| node_text(ty, source))
}

/// If `decl_type` matches a `TypedName` source in `spec` (by final `.`-segment,
/// so both `HttpServletRequest` and `javax.servlet.http.HttpServletRequest`
/// match `HttpServletRequest`), return that source's description.
fn typed_source_description(spec: &TaintSpec, decl_type: &str) -> Option<String> {
    let seg = type_final_segment(decl_type);
    spec.sources.iter().find_map(|matcher| match matcher {
        NodeMatcher::TypedName {
            type_name,
            description,
        } if type_name == seg => Some(description.clone()),
        _ => None,
    })
}

/// The final `.`-segment of a declared type, with array/generic suffixes
/// stripped: `javax.servlet.http.HttpServletRequest` and `HttpServletRequest`
/// both yield `HttpServletRequest`; `Cookie[]` yields `Cookie`.
fn type_final_segment(type_text: &str) -> &str {
    let mut base = type_text.trim();
    if base.ends_with('>') {
        if let Some(lt) = base.find('<') {
            base = base[..lt].trim_end();
        }
    }
    while let Some(stripped) = base.strip_suffix("[]") {
        base = stripped.trim_end();
    }
    base.rsplit('.').next().unwrap_or(base).trim()
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    &source[node.byte_range()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parser::parse_file;
    use crate::Language;

    pub(super) fn analyze(src: &str, spec: &TaintSpec) -> Vec<TaintFinding> {
        let Some(tree) = parse_file(src, Language::Java) else {
            panic!("Java fixture should parse");
        };
        analyze_tree(tree.root_node(), src, spec, None)
    }

    fn run_rule(rule_id: &str, src: &str) -> usize {
        let spec = java_taint_rule_specs()
            .into_iter()
            .find(|(id, _)| *id == rule_id)
            .map(|(_, spec)| spec)
            .expect("rule spec");
        analyze(src, &spec)
            .iter()
            .filter(|f| finding_belongs_to(rule_id, f))
            .count()
    }

    #[test]
    fn request_is_recognised_by_declared_type_not_name() {
        let vulnerable = "class C { void f(javax.servlet.http.HttpServletRequest incoming) throws Exception { new java.io.FileReader(incoming.getParameter(\"a\")); } }";
        let other_type = "class C { void f(Properties incoming) throws Exception { new java.io.FileReader(incoming.getParameter(\"a\")); } }";
        assert_eq!(run_rule("java/taint-path-traversal", vulnerable), 1);
        assert_eq!(run_rule("java/taint-path-traversal", other_type), 0);
    }

    #[test]
    fn conditional_clean_reassignment_keeps_taint_but_straight_line_clears_it() {
        let conditional = "class C { void f(HttpServletRequest request) throws Exception { String p = request.getParameter(\"a\"); if (p == null) p = \"\"; new java.io.FileReader(p); } }";
        let straight = "class C { void f(HttpServletRequest request) throws Exception { String p = request.getParameter(\"a\"); p = \"fixed\"; new java.io.FileReader(p); } }";
        assert_eq!(run_rule("java/taint-path-traversal", conditional), 1);
        assert_eq!(run_rule("java/taint-path-traversal", straight), 0);
    }

    #[test]
    fn only_the_sql_text_of_a_jdbc_template_call_is_a_sink() {
        let text = "class C { JdbcTemplate jdbc; void f(HttpServletRequest request) { jdbc.queryForObject(\"select \" + request.getParameter(\"a\"), Long.class); } }";
        let bound = "class C { JdbcTemplate jdbc; void f(HttpServletRequest request) { jdbc.queryForObject(\"select ?\", new Object[] { request.getParameter(\"a\") }, Long.class); } }";
        assert_eq!(run_rule("java/taint-sql-injection", text), 1);
        assert_eq!(run_rule("java/taint-sql-injection", bound), 0);
    }

    #[test]
    fn fixed_non_shell_program_is_argument_injection_and_a_shell_is_command_injection() {
        let fixed = "class C { void f(HttpServletRequest request) throws Exception { Runtime.getRuntime().exec(new String[] { \"ls\", request.getParameter(\"a\") }); } }";
        let shell = "class C { void f(HttpServletRequest request) throws Exception { Runtime.getRuntime().exec(new String[] { \"/bin/sh\", \"-c\", request.getParameter(\"a\") }); } }";
        // A fixed program rules out shell metacharacters, not option injection.
        assert_eq!(run_rule("java/taint-command-injection", fixed), 0);
        assert_eq!(run_rule(ARGUMENT_INJECTION_RULE, fixed), 1);
        assert_eq!(run_rule("java/taint-command-injection", shell), 1);
        assert_eq!(run_rule(ARGUMENT_INJECTION_RULE, shell), 0);
    }

    #[test]
    fn a_clean_reassignment_only_hides_taint_from_later_statements() {
        let head = "class C { void f(HttpServletRequest request) throws Exception { String p = request.getParameter(\"a\"); ";
        let tail = " } }";
        let cases = [
            // The sink runs before the value is replaced.
            ("new java.io.FileReader(p); p = \"fixed\";", 1),
            // The replacement may not run: the sink can still see the request value.
            ("try { run(); p = \"fixed\"; } catch (Exception e) { } new java.io.FileReader(p);", 1),
            ("boolean ok = check() && (p = \"fixed\") != null; new java.io.FileReader(p);", 1),
            // Back edge: the request value reaches the sink on the next iteration.
            ("p = \"fixed\"; while (more()) { new java.io.FileReader(p); p = request.getParameter(\"b\"); }", 1),
            // Straight-line replacement before the sink.
            ("p = \"fixed\"; new java.io.FileReader(p);", 0),
            // Tainted again after the replacement.
            ("p = \"fixed\"; p = request.getParameter(\"b\"); new java.io.FileReader(p);", 1),
        ];
        for (body, want) in cases {
            let src = format!("{head}{body}{tail}");
            assert_eq!(run_rule("java/taint-path-traversal", &src), want, "{body}");
        }
    }

    #[test]
    fn container_add_then_get_carries_taint() {
        let src = "class C { void f(HttpServletRequest request) throws Exception { java.util.List<String> l = new java.util.ArrayList<String>(); l.add(request.getParameter(\"a\")); new java.io.FileReader(l.get(0)); } }";
        assert_eq!(run_rule("java/taint-path-traversal", src), 1);
    }

    #[test]
    fn deep_call_chain_is_not_exponential() {
        let n = 40;
        let mut expr = String::from("request.getParameter(\"x\")");
        for _ in 0..n {
            expr = format!("{expr}.trim()");
        }
        let mut nested = String::from("\"safe\"");
        for _ in 0..n {
            nested = format!("wrap({nested})");
        }
        let src = format!(
            "class C {{ String wrap(String s) {{ return s; }}\n void run(HttpServletRequest request, Statement stmt) throws Exception {{\n String a = {nested};\n String b = {expr};\n stmt.executeQuery(a);\n stmt.executeQuery(b);\n }} }}"
        );
        let start = std::time::Instant::now();
        let findings = analyze(&src, &sql_injection_spec());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "took {:?}",
            start.elapsed()
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    #[test]
    fn sql_injection_via_spring_request_param() {
        let src = r#"
class Controller {
    void find(@RequestParam String name, Statement stmt) throws Exception {
        String query = "SELECT * FROM users WHERE name = '" + name + "'";
        stmt.executeQuery(query);
    }
}
"#;
        let findings = analyze(src, &sql_injection_spec());
        assert!(
            !findings.is_empty(),
            "should detect Spring param into SQL: {findings:?}"
        );
    }

    #[test]
    fn command_injection_via_servlet_request() {
        let src = r#"
class Controller {
    void run(HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        Runtime.getRuntime().exec(cmd);
    }
}
"#;
        let findings = analyze(src, &command_injection_spec());
        assert!(
            !findings.is_empty(),
            "should detect servlet request into Runtime.exec: {findings:?}"
        );
    }

    #[test]
    fn ssrf_transitive_flow() {
        let src = r#"
class Controller {
    void fetch(HttpServletRequest req) throws Exception {
        String raw = req.getParameter("url");
        String target = "https://internal/" + raw;
        new URL(target);
    }
}
"#;
        let findings = analyze(src, &ssrf_spec());
        assert!(
            !findings.is_empty(),
            "should detect transitive servlet SSRF: {findings:?}"
        );
    }

    #[test]
    fn unsafe_deserialization_constructor_sink() {
        let src = r#"
class Controller {
    void load(HttpServletRequest request) throws Exception {
        InputStream input = request.getInputStream();
        ObjectInputStream ois = new ObjectInputStream(input);
        ois.readObject();
    }
}
"#;
        let findings = analyze(src, &unsafe_deserialization_spec());
        assert!(
            findings
                .iter()
                .any(|finding| finding.sink_description.contains("ObjectInputStream")),
            "should detect tainted ObjectInputStream constructor: {findings:?}"
        );
    }

    #[test]
    fn load_is_a_deserialization_sink_only_on_yaml_receivers() {
        let yaml = r#"
class C {
    void a(HttpServletRequest request) { new Yaml().load(request.getParameter("d")); }
    void b(HttpServletRequest request) { Yaml y = new Yaml(); y.load(request.getParameter("d")); }
    void c(HttpServletRequest request, Yaml parser) { parser.load(request.getParameter("d")); }
}
"#;
        let findings = analyze(yaml, &unsafe_deserialization_spec());
        assert_eq!(findings.len(), 3, "{findings:?}");
        let other = r#"
class C {
    void a(HttpServletRequest request, Properties props) throws Exception { props.load(request.getInputStream()); }
    void b(HttpServletRequest request) { ServiceLoader.load(request.getParameter("c")); }
    void c(HttpServletRequest request, Config config) { config.load(request.getParameter("p")); }
    void d(HttpServletRequest request) { load(request.getParameter("p")); }
}
"#;
        let findings = analyze(other, &unsafe_deserialization_spec());
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn load_as_is_a_deserialization_sink_only_on_yaml_receivers() {
        let yaml = r#"
class C {
    void a(HttpServletRequest request) { new Yaml().loadAs(request.getParameter("d"), Object.class); }
    void b(HttpServletRequest request) { Yaml y = new Yaml(); y.loadAs(request.getParameter("d"), Config.class); }
}
"#;
        let findings = analyze(yaml, &unsafe_deserialization_spec());
        assert_eq!(findings.len(), 2, "{findings:?}");
        let other = r#"
class C {
    void a(HttpServletRequest request, ConfigLoader loader) { loader.loadAs(request.getParameter("p"), Config.class); }
}
"#;
        let findings = analyze(other, &unsafe_deserialization_spec());
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn exchange_is_an_ssrf_sink_only_with_a_rest_template_shaped_call() {
        let rest = r#"
class C {
    void a(HttpServletRequest request) {
        restTemplate.exchange(request.getParameter("u"), HttpMethod.GET, null, String.class);
    }
}
"#;
        assert_eq!(analyze(rest, &ssrf_spec()).len(), 1);
        let other = r#"
class C {
    void a(HttpServletRequest request) { exchanger.exchange(request.getParameter("u")); }
}
"#;
        assert!(analyze(other, &ssrf_spec()).is_empty());
    }

    #[test]
    fn clean_literal_no_command_finding() {
        let src = r#"
class Controller {
    void run(HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        Runtime.getRuntime().exec("id");
    }
}
"#;
        let findings = analyze(src, &command_injection_spec());
        assert!(
            findings.is_empty(),
            "literal command should not trigger taint: {findings:?}"
        );
    }

    // --- expression-language, JNDI and log injection (issue #642) ---

    const EL: &str = "java/taint-expression-language-injection";
    const JNDI: &str = "java/taint-jndi-injection";
    const LOG: &str = "java/taint-log-injection";

    #[test]
    fn el_sinks_take_the_expression_argument_only() {
        let tainted = "class C { void f(HttpServletRequest request, ExpressionParser parser) { parser.parseExpression(request.getParameter(\"e\")); } }";
        let constant = "class C { void f(HttpServletRequest request, ExpressionParser parser) { parser.parseExpression(\"a.b\").getValue(request.getParameter(\"x\")); } }";
        assert_eq!(run_rule(EL, tainted), 1);
        assert_eq!(run_rule(EL, constant), 0);
    }

    #[test]
    fn spel_simple_context_suppresses_only_when_every_evaluation_uses_it() {
        let chained = "class C { void f(HttpServletRequest request, ExpressionParser parser) { parser.parseExpression(request.getParameter(\"e\")).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build()); } }";
        let unsafe_second = "class C { void f(HttpServletRequest request, ExpressionParser parser) { EvaluationContext c = SimpleEvaluationContext.forReadOnlyDataBinding().build(); Expression x = parser.parseExpression(request.getParameter(\"e\")); x.getValue(c); x.getValue(); } }";
        assert_eq!(run_rule(EL, chained), 0);
        assert_eq!(run_rule(EL, unsafe_second), 1);
    }

    #[test]
    fn jndi_lookup_needs_a_dominating_check() {
        let bare = "class C { void f(HttpServletRequest request, Context ctx) throws Exception { ctx.lookup(request.getParameter(\"n\")); } }";
        let guarded = "class C { static final Set<String> OK = Set.of(\"a\"); void f(HttpServletRequest request, Context ctx) throws Exception { String n = request.getParameter(\"n\"); if (!OK.contains(n)) { return; } ctx.lookup(n); } }";
        let weak = "class C { static final Set<String> OK = Set.of(\"a\"); void f(HttpServletRequest request, Context ctx) throws Exception { String n = request.getParameter(\"n\"); if (!OK.contains(n)) { log(); } ctx.lookup(n); } }";
        assert_eq!(run_rule(JNDI, bare), 1);
        assert_eq!(run_rule(JNDI, guarded), 0);
        assert_eq!(run_rule(JNDI, weak), 1);
    }

    #[test]
    fn log_injection_needs_both_cr_and_lf_removed() {
        let raw = "class C { Logger log; void f(HttpServletRequest request) { log.info(\"u {}\", request.getParameter(\"u\")); } }";
        let both = "class C { Logger log; void f(HttpServletRequest request) { log.info(\"u {}\", request.getParameter(\"u\").replaceAll(\"[\\r\\n]\", \"_\")); } }";
        let lf_only = "class C { Logger log; void f(HttpServletRequest request) { log.info(\"u {}\", request.getParameter(\"u\").replace(\"\\n\", \"_\")); } }";
        assert_eq!(run_rule(LOG, raw), 1);
        assert_eq!(run_rule(LOG, both), 0);
        assert_eq!(run_rule(LOG, lf_only), 1);
    }

    fn summaries(src: &str) -> Vec<FunctionTaintSummary> {
        let Some(tree) = parse_file(src, Language::Java) else {
            panic!("Java fixture should parse");
        };
        let specs = java_taint_rule_specs();
        extract_cross_file_summaries(tree.root_node(), src, None, &specs)
    }

    #[test]
    fn cross_file_summary_records_param_to_sink() {
        let src = r#"
class QueryHelper {
    static Statement stmt;
    public static void runQuery(String term) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + term + "'");
    }
}
"#;
        let found = summaries(src);
        let helper = found
            .iter()
            .find(|s| s.name == "runQuery")
            .expect("runQuery should be summarized");
        let flow = helper
            .params_to_sink
            .iter()
            .find(|f| f.param_index == 0)
            .expect("param 0 should reach a sink");
        assert_eq!(flow.sink_rule_id, "java/taint-sql-injection");
    }

    #[test]
    fn cross_file_summary_records_param_to_return() {
        let src = r#"
class Passthrough {
    public static String clean(String value) {
        return value.trim();
    }
}
"#;
        let found = summaries(src);
        let helper = found
            .iter()
            .find(|s| s.name == "clean")
            .expect("clean should be summarized");
        assert!(
            helper.params_to_return.contains(&0),
            "param 0 should flow to the return value: {helper:?}"
        );
    }

    #[test]
    fn cross_file_summary_skips_methods_with_no_flow() {
        // `log` neither sinks nor returns its parameter, so it must not be
        // summarized at all.
        let src = r#"
class Plain {
    public static void log(String message) {
        System.out.println("constant");
    }
}
"#;
        let found = summaries(src);
        assert!(
            found.iter().all(|s| s.name != "log"),
            "method with no param flow should not be summarized: {found:?}"
        );
    }

    #[test]
    fn compose_lifts_forwarded_param_to_cross_file_sink() {
        // Middle helper `process` forwards its parameter into a same-package
        // helper `runQuery` that sinks it. Its base summary records nothing;
        // composing it against `runQuery`'s summary must lift the cross-file
        // sink into `process`'s own params_to_sink (the A->f->g->sink hop).
        let sink_src = r#"
class QueryHelper {
    static Statement stmt;
    static void runQuery(String term) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + term + "'");
    }
}
"#;
        let middle_src = r#"
class Service {
    static void process(String term) throws Exception {
        QueryHelper.runQuery(term);
    }
}
"#;
        let sink_path = PathBuf::from("QueryHelper.java");
        let mut map = CrossFileSummaryMap::new();
        map.insert(sink_path.clone(), summaries(sink_src));

        // Sanity: the base summary of `process` records no sink flow.
        assert!(
            summaries(middle_src)
                .iter()
                .find(|s| s.name == "process")
                .is_none_or(|s| s.params_to_sink.is_empty()),
            "base summary of process must not record a sink flow"
        );

        let tree = parse_file(middle_src, Language::Java).expect("parse middle");
        let specs = java_taint_rule_specs();
        let allowed: HashSet<String> = specs.iter().map(|(id, _)| id.to_string()).collect();
        let composed = compose_cross_file_summaries(
            tree.root_node(),
            middle_src,
            None,
            &specs,
            std::slice::from_ref(&sink_path),
            &map,
            &allowed,
        );
        let process = composed
            .iter()
            .find(|s| s.name == "process")
            .expect("process should gain a composed summary");
        let flow = process
            .params_to_sink
            .iter()
            .find(|f| f.param_index == 0)
            .expect("param 0 should reach the cross-file sink");
        assert_eq!(flow.sink_rule_id, "java/taint-sql-injection");
    }

    #[test]
    fn compose_is_taint_sensitive_across_the_hop() {
        // The middle helper replaces its parameter with a constant before the
        // cross-file call, so the composed summary must NOT record a sink flow
        // (the negative multi-hop shape — no configured Java sanitizer needed).
        let sink_src = r#"
class QueryHelper {
    static Statement stmt;
    static void runQuery(String term) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + term + "'");
    }
}
"#;
        let middle_src = r#"
class Service {
    static void process(String term) throws Exception {
        String safe = "constant";
        QueryHelper.runQuery(safe);
    }
}
"#;
        let sink_path = PathBuf::from("QueryHelper.java");
        let mut map = CrossFileSummaryMap::new();
        map.insert(sink_path.clone(), summaries(sink_src));

        let tree = parse_file(middle_src, Language::Java).expect("parse middle");
        let specs = java_taint_rule_specs();
        let allowed: HashSet<String> = specs.iter().map(|(id, _)| id.to_string()).collect();
        let composed = compose_cross_file_summaries(
            tree.root_node(),
            middle_src,
            None,
            &specs,
            std::slice::from_ref(&sink_path),
            &map,
            &allowed,
        );
        assert!(
            composed.iter().all(|s| s.params_to_sink.is_empty()),
            "a clean (constant) argument must not compose a sink flow: {composed:?}"
        );
    }

    #[test]
    fn nested_lambda_parameter_does_not_taint_parent_scope() {
        let src = r#"
class Controller {
    private String name = "https://example.com";

    void fetch() throws Exception {
        Function<String, String> normalize = (@RequestParam String name) -> name.trim();
        new URL(name);
    }
}
"#;
        let findings = analyze(src, &ssrf_spec());
        assert!(
            findings.is_empty(),
            "nested lambda parameter should not taint parent scope: {findings:?}"
        );
    }

    #[test]
    fn execute_sink_requires_jdbc_shape() {
        let src = r#"
class C extends Base {
    void run(HttpServletRequest request, ExecutorService executor, Statement stmt) throws Exception {
        String p = request.getParameter("p");
        executor.execute(p);
        super.execute(p);
        super.execute(p, p, p, p);
        stmt.execute(p);
        stmt.execute(p, new String[] {"a"});
    }
}
"#;
        let findings = analyze(src, &sql_injection_spec());
        let mut lines: Vec<usize> = findings.iter().map(|f| f.sink_line).collect();
        lines.sort_unstable();
        assert_eq!(lines, vec![8, 9], "{findings:?}");
    }

    #[test]
    fn sql_flow_sensitive_constant_replacement() {
        let src = r#"
class C {
    void tp(HttpServletRequest request, Statement stmt) throws Exception {
        String p = request.getParameter("p");
        int num = 106;
        String bar = (7 * 42) - num > 200 ? "safe" : p;
        stmt.executeQuery("SELECT " + bar);
    }
    void ok(HttpServletRequest request, Statement stmt) throws Exception {
        String p = request.getParameter("p");
        int num = 86;
        String bar = (7 * 42) - num > 200 ? "safe" : p;
        stmt.executeQuery("SELECT " + bar);
    }
    void ok_reassigned(HttpServletRequest request, Statement stmt) throws Exception {
        String p = request.getParameter("p");
        p = "constant";
        stmt.executeQuery("SELECT " + p);
    }
}
"#;
        let findings = analyze(src, &sql_injection_spec());
        let mut lines: Vec<usize> = findings.iter().map(|f| f.sink_line).collect();
        lines.sort_unstable();
        assert_eq!(lines, vec![7], "{findings:?}");
    }
}
