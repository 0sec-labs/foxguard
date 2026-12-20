//! SQL sinks of the Java taint rules: which `execute(..)` calls can be JDBC,
//! which Spring JDBC calls take SQL text, and the SQL-text argument of a
//! JDBC/JPA call. See `docs/precision.md`.

use super::*;

/// True when an `execute(...)` call can plausibly be `Statement.execute`.
///
/// `execute` is also the name of `Executor.execute(Runnable)`, Struts
/// `Action.execute(mapping, form, request, response)` and every
/// `super.execute(...)` delegation in a framework subclass, none of which run
/// SQL. JDBC's `execute` takes one argument (the SQL) or two (SQL plus
/// auto-generated-keys flag / column indexes / column names).
///
/// A receiver declared with a type that names no SQL API (for example a
/// project `CommandExecutionService` field) is not a statement, and an
/// unqualified `execute(..)` in a file that declares its own `execute` method
/// calls that method, whose body is analysed on its own.
pub(crate) fn is_plausible_jdbc_execute(node: Node<'_>, source: &str) -> bool {
    let arity = call_arguments(node).map_or(0, |args| args.named_child_count());
    if !(1..=2).contains(&arity) {
        return false;
    }
    match call_receiver_text(node, source) {
        None => !file_declares_method(node, "execute", source),
        Some(receiver) => {
            let lower = receiver.trim().to_ascii_lowercase();
            lower != "super"
                && !["executor", "pool", "scheduler", "dispatcher"]
                    .iter()
                    .any(|hint| lower.contains(hint))
                && receiver_declared_type(node, source).is_none_or(|ty| type_may_run_sql(&ty))
        }
    }
}

/// The declared type of a plain `name` or `this.name` receiver, when the file
/// declares it.
fn receiver_declared_type(call: Node<'_>, source: &str) -> Option<String> {
    let receiver = call.child_by_field_name("object")?;
    let name = match receiver.kind() {
        "identifier" => node_text(receiver, source),
        "field_access"
            if receiver
                .child_by_field_name("object")
                .is_some_and(|o| o.kind() == "this") =>
        {
            node_text(receiver.child_by_field_name("field")?, source)
        }
        _ => return None,
    };
    declared_type_of(receiver, name, source).filter(|ty| !ty.is_empty())
}

/// True when a declared receiver type may run SQL: JDBC statements, Spring JDBC
/// templates, jOOQ, Hibernate sessions and project DAO / database wrappers. A
/// single-letter type variable stays plausible.
fn type_may_run_sql(ty: &str) -> bool {
    let base = ty.split('<').next().unwrap_or(ty).trim();
    if base.len() == 1 {
        return true;
    }
    let lower = base.to_ascii_lowercase();
    [
        "statement",
        "jdbc",
        "sql",
        "dslcontext",
        "database",
        "db",
        "connection",
        "session",
        "query",
        "template",
        "dao",
        "repositor",
        "entitymanager",
    ]
    .iter()
    .any(|hint| lower.contains(hint))
}

fn file_declares_method(node: Node<'_>, name: &str, source: &str) -> bool {
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "method_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|id| node_text(id, source) == name)
        {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// A Spring `JdbcTemplate` / `NamedParameterJdbcTemplate` call that takes SQL
/// text as its first argument: `query*`, `update`, `batchUpdate` or `execute`
/// on a receiver declared with a Spring JDBC type or named like one.
pub(crate) fn is_jdbc_template_sql_call(node: Node<'_>, source: &str) -> bool {
    const TYPES: &[&str] = &[
        "JdbcTemplate",
        "JdbcOperations",
        "NamedParameterJdbcTemplate",
        "NamedParameterJdbcOperations",
    ];
    const METHODS: &[&str] = &[
        "query",
        "queryForObject",
        "queryForList",
        "queryForMap",
        "queryForRowSet",
        "queryForStream",
        "queryForLong",
        "queryForInt",
        "update",
        "batchUpdate",
        "execute",
    ];
    node.kind() == "method_invocation"
        && typed_call_matches(
            node,
            source,
            &strings(TYPES),
            &strings(&["jdbc"]),
            &strings(METHODS),
        )
}

/// Methods whose first argument is SQL or JPQL text: `Statement.execute*`,
/// `addBatch`, `Connection.prepareStatement` / `prepareCall` and
/// `EntityManager.createQuery` / `createNativeQuery`.
pub(super) fn is_sql_text_method(node: Node<'_>, source: &str) -> bool {
    node.kind() == "method_invocation"
        && matches!(
            call_method_name(node, source),
            Some(
                "execute"
                    | "executeQuery"
                    | "executeUpdate"
                    | "executeLargeUpdate"
                    | "addBatch"
                    | "prepareStatement"
                    | "prepareCall"
                    | "createQuery"
                    | "createNativeQuery"
            )
        )
}

pub(super) fn sql_text_argument_taint(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
) -> Option<TaintInfo> {
    let args = call_arguments(node)?;
    let first = args.named_child(0)?;
    expression_taint(first, source, spec, policy, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_sink_needs_a_sql_receiver_and_tainted_sql_text() {
        let src = r#"
class C {
    private final CommandExecutionService commandExecutionService;
    private final Statement stmt;
    void run(HttpServletRequest request, java.io.File dir) throws Exception {
        String p = request.getParameter("p");
        commandExecutionService.execute(dir, p);
        commandExecutionService.execute(null, "ls " + p);
        stmt.execute("SELECT 1", new String[] {p});
        stmt.execute("SELECT * FROM t WHERE a = '" + p + "'");
        execute(dir, p);
    }
    private Object execute(java.io.File dir, String command) { return command; }
}
"#;
        let findings = super::super::tests::analyze(src, &sql_injection_spec());
        let lines: Vec<usize> = findings.iter().map(|f| f.sink_line).collect();
        assert_eq!(lines, vec![10], "{findings:?}");
    }
}
