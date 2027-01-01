use super::*;
use tree_sitter::Parser;

/// Parse `body` as a class and report whether the `sink(...)` call is safe.
fn safe(src: &str, html: bool) -> bool {
    let mut p = Parser::new();
    p.set_language(&tree_sitter_java::LANGUAGE.into()).unwrap();
    let tree = p.parse(src, None).unwrap();
    let mut found = None;
    walk(tree.root_node(), &mut |n| {
        if n.kind() == "method_invocation"
            && n.child_by_field_name("name")
                .is_some_and(|x| &src[x.byte_range()] == "sink")
        {
            found = Some(n);
        }
    });
    sink_args_safe(found.expect("sink call"), src, html, &[])
}

fn method(body: &str) -> String {
    format!("class T {{ void m(HttpServletRequest req) {{ String param = req.getParameter(\"x\"); {body} }} }}")
}

#[test]
fn static_helper_with_constant_arguments_is_safe_but_input_readers_are_not() {
    // JDK and library helpers depend only on their arguments. (The old
    // expectation also trusted `Helpers.name("k")` for an unknown project
    // class; that assumption is gone, see the next test.)
    assert!(safe(
        &method("String v = java.util.Objects.toString(\"k\"); sink(v);"),
        false
    ));
    assert!(safe(
        &method("String v = java.util.Arrays.asList(\"k\").get(0); sink(v);"),
        false
    ));
    assert!(!safe(
        &method("String v = Helpers.name(param); sink(v);"),
        false
    ));
    assert!(!safe(
        &method("String v = System.getenv(\"HOME\"); sink(v);"),
        false
    ));
}

#[test]
fn upper_snake_names_are_constants_and_any_unsafe_argument_blocks_the_veto() {
    let src =
        "class T { static final String BASE_DIR = \"/srv\"; void m() { sink(BASE_DIR + \"x\"); } }";
    assert!(safe(src, false));
    let src = "class T { void m(HttpServletRequest req) { String p = req.getParameter(\"x\"); sink(\"fixed\", p); } }";
    assert!(!safe(src, false));
}

#[test]
fn constant_condition_ternary() {
    let tp =
        method("int num = 106; String bar = (7 * 18) + num > 200 ? param : \"safe\"; sink(bar);");
    let ok =
        method("int num = 106; String bar = (7 * 18) + num > 200 ? \"safe\" : param; sink(bar);");
    assert!(!safe(&tp, false));
    assert!(safe(&ok, false));
}

#[test]
fn constant_condition_if() {
    let tp = method(
        "int n = 86; String bar; if ((7 * 42) - n > 200) bar = param; else bar = \"x\"; sink(bar);",
    );
    let ok = method(
        "int n = 86; String bar; if ((7 * 42) - n > 200) bar = \"x\"; else bar = param; sink(bar);",
    );
    assert!(!safe(&tp, false));
    assert!(safe(&ok, false));
}

#[test]
fn unknown_condition_joins_branches() {
    let src = method("String bar = \"a\"; if (param.length() > 3) { bar = param; } sink(bar);");
    assert!(!safe(&src, false));
}

#[test]
fn reassignment_and_sanitiser() {
    let tp = method("String bar = \"ok\"; bar = param; sink(bar);");
    let ok = method("String bar = param; bar = \"ok\"; sink(bar);");
    assert!(!safe(&tp, false));
    assert!(safe(&ok, false));
    let enc = method("String bar = Encode.forHtml(param); sink(bar);");
    assert!(safe(&enc, true));
    assert!(!safe(&enc, false));
}

#[test]
fn list_element_selection() {
    let tp = method("java.util.List<String> l = new java.util.ArrayList<String>(); l.add(\"safe\"); l.add(param); l.add(\"more\"); l.remove(0); String bar = l.get(0); sink(bar);");
    let ok = method("java.util.List<String> l = new java.util.ArrayList<String>(); l.add(\"safe\"); l.add(param); l.add(\"more\"); l.remove(0); String bar = l.get(1); sink(bar);");
    assert!(!safe(&tp, false));
    assert!(safe(&ok, false));
}

#[test]
fn map_element_selection() {
    let tp = method("java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>(); m.put(\"a\", \"x\"); m.put(\"b\", param); String bar = (String) m.get(\"b\"); sink(bar);");
    let ok = method("java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>(); m.put(\"a\", \"x\"); m.put(\"b\", param); String bar = (String) m.get(\"a\"); sink(bar);");
    let removed = method("java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>(); m.put(\"b\", param); m.remove(\"b\"); String bar = (String) m.get(\"b\"); sink(bar);");
    assert!(!safe(&tp, false));
    assert!(safe(&ok, false));
    assert!(safe(&removed, false));
}

#[test]
fn switch_selects_constant() {
    let head = "String guess = \"ABC\"; char t = guess.charAt(1); String bar;";
    let tp = method(&format!("{head} switch (t) {{ case 'A': bar = \"a\"; break; case 'B': bar = param; break; default: bar = \"d\"; }} sink(bar);"));
    let ok = method(&format!("{head} switch (t) {{ case 'A': bar = param; break; case 'B': bar = \"b\"; break; default: bar = param; }} sink(bar);"));
    let unknown = method("String bar; switch (param) { case \"A\": bar = \"a\"; break; default: bar = param; } sink(bar);");
    assert!(!safe(&tp, false));
    assert!(safe(&ok, false));
    assert!(!safe(&unknown, false));
}

#[test]
fn same_file_helper_is_interpreted() {
    let tp = "class T { void m(HttpServletRequest req) { String param = req.getParameter(\"x\"); String bar = new Test().f(param); sink(bar); } private class Test { public String f(String p) { String b = \"x\"; b = p; return b; } } }";
    let ok = "class T { void m(HttpServletRequest req) { String param = req.getParameter(\"x\"); String bar = new Test().f(param); sink(bar); } private class Test { public String f(String p) { String b = p; b = \"x\"; return b; } } }";
    assert!(!safe(tp, false));
    assert!(safe(ok, false));
}

#[test]
fn unknown_values_are_not_safe() {
    assert!(!safe("class T { void m() { sink(field); } }", false));
    assert!(!safe("class T { void m() { sink(other()); } }", false));
}

#[test]
fn upper_snake_parameters_and_other_declared_names_are_never_constants() {
    for src in [
        "class T { void m(@RequestParam String USER_INPUT) { sink(USER_INPUT); } }",
        "class T { void m(HttpServletRequest req, String USER_INPUT) { sink(USER_INPUT); } }",
        "class T { void m(String... ARGS) { sink(ARGS); } }",
        "class T { void m() { items.forEach(ITEM -> sink(ITEM)); } }",
        "class T { void m() { items.forEach((String ITEM) -> sink(ITEM)); } }",
        "class T { void m(java.util.List<String> xs) { for (String ITEM : xs) { sink(ITEM); } } }",
        "class T { void m() { try { run(); } catch (Exception ERR) { sink(ERR); } } }",
        "class T { void m(HttpServletRequest req) { String RAW; RAW = req.getParameter(\"x\"); sink(RAW); } }",
        // A parameter shadows a constant field of the same name.
        "class T { static final String CMD = \"ls\"; void m(String CMD) { sink(CMD); } }",
        // A plain or merely static field is not a constant.
        "class T { static String MODE = \"a\"; void m() { sink(MODE); } }",
        "class T { final String MODE = \"a\"; void m() { sink(MODE); } }",
        "class T { static final String HOME = System.getenv(\"HOME\"); void m() { sink(HOME); } }",
        // Nothing declares it: unknown, not a constant.
        "class T { void m() { sink(UNDECLARED_NAME); } }",
        "class T { void m() { sink(this.UNDECLARED_NAME); } }",
    ] {
        assert!(!safe(src, false), "{src}");
    }
}

#[test]
fn upper_snake_names_that_resolve_to_constants_are_safe() {
    for src in [
        "class T { static final String BASE = \"ls\"; void m() { sink(BASE); } }",
        "class T { private static final String BASE = \"ls\"; static final String FULL = BASE + \" -l\"; void m() { sink(FULL); } }",
        "class T { static final String BASE = \"ls\"; void m() { sink(T.BASE); } }",
        "class T { static final String BASE = \"ls\"; void m() { sink(this.BASE); } }",
        "interface K { String BASE = \"ls\"; default void m() { sink(BASE); } }",
        "enum E { FIRST, SECOND; void m() { sink(FIRST); } }",
        "import static a.b.Config.BASE; class T { void m() { sink(BASE); } }",
        "class T { static class N { static final String BASE = \"ls\"; void m() { sink(BASE); } } }",
    ] {
        assert!(safe(src, false), "{src}");
    }
}

#[test]
fn helpers_that_read_request_context_are_not_safe() {
    for src in [
        // Body is in the file and reads thread state.
        "class T { static final ThreadLocal<String> CURRENT = new ThreadLocal<>(); void m() { sink(Helper.currentInput()); } } class Helper { static final ThreadLocal<String> CURRENT = new ThreadLocal<>(); static String currentInput() { return CURRENT.get(); } }",
        // Body is in the file and returns a static field set from a request.
        "class T { void m() { sink(Helper.last()); } } class Helper { static String last; static void set(HttpServletRequest r) { last = r.getParameter(\"x\"); } static String last() { return last; } }",
        // Body is in the file and calls a source.
        "class T { void m() { sink(Helper.fromRequest()); } } class Helper { static String fromRequest() { return ((javax.servlet.http.HttpServletRequest) RequestContextHolder.getRequestAttributes()).getParameter(\"x\"); } }",
        // Context holders are never trusted, in the file or not.
        "class T { void m() { sink(RequestContextHolder.currentRequestAttributes()); } }",
        "class T { void m() { sink(RequestContextHolder.currentRequestAttributes().getAttribute(\"user\", 0)); } }",
        "class T { void m() { sink(SecurityContextHolder.getContext().getAuthentication().getName()); } }",
        "class T { void m() { sink(MDC.get(\"user\")); } }",
        // An overloaded or recursive helper cannot be resolved.
        "class T { void m() { sink(Helper.a(\"k\")); } } class Helper { static String a(String k) { return CURRENT.get(); } static String a(int k) { return \"x\"; } }",
    ] {
        assert!(!safe(src, false), "{src}");
    }
}

#[test]
fn helpers_whose_body_is_in_the_file_are_judged_by_the_body() {
    for src in [
        "class T { void m() { sink(Helper.name(\"k\")); } } class Helper { static String name(String k) { return k + \"x\"; } }",
        "class T { void m() { sink(Helper.fixed()); } } class Helper { static final String BASE = \"a\"; static String fixed() { return BASE; } }",
    ] {
        assert!(safe(src, false), "{src}");
    }
    // The body returns its (request-derived) argument.
    let src = "class T { void m(HttpServletRequest req) { sink(Helper.id(req.getParameter(\"x\"))); } } class Helper { static String id(String k) { return k; } }";
    assert!(!safe(src, false));
}

#[test]
fn project_helper_declared_elsewhere_is_unknown_even_with_safe_arguments() {
    // The body is not available: it may ignore its arguments and read
    // request, thread or static state, so nothing is proven.
    for body in [
        "sink(Elsewhere.make(\"k\"));",
        "sink(Elsewhere.currentInput());",
        "sink(pkg.Elsewhere.make(\"k\"));",
        "String v = pkg.Helpers.make().name(\"k\"); sink(v);",
        "sink(Elsewhere.make(param));",
    ] {
        assert!(!safe(&method(body), false), "{body}");
    }
    // JDK and well-known library calls are still a function of their arguments.
    assert!(safe(&method("sink(String.valueOf(\"k\"));"), false));
    assert!(safe(
        &method("sink(java.nio.file.Paths.get(\"/srv\", \"k\"));"),
        false
    ));
}

#[test]
fn qualified_fields_are_constants_only_when_resolved_or_from_the_jdk() {
    for src in [
        // Another file may assign request data to a public static field.
        "class T { void m() { sink(OtherState.USER_COMMAND); } }",
        "class T { void m() { sink(pkg.OtherState.USER_COMMAND); } }",
        "class T { void m() { sink(OtherState.userCommand); } }",
        // A class of this file declares it, but not as a constant.
        "class T { void m() { sink(State.USER_COMMAND); } } class State { public static String USER_COMMAND; }",
        "class T { void m() { sink(State.USER_COMMAND); } } class State { public static final String USER_COMMAND = System.getenv(\"X\"); }",
        "class T { void m() { sink(State.MISSING); } } class State { }",
        // A local value's field is not a type's constant.
        "class T { void m(Holder HOLDER) { sink(HOLDER.NAME); } }",
    ] {
        assert!(!safe(src, false), "{src}");
    }
    for src in [
        "class T { void m() { sink(State.COMMAND); } } class State { public static final String COMMAND = \"ls\"; }",
        "import java.io.File; class T { void m() { sink(File.separator); } }",
        "class T { void m() { sink(java.io.File.pathSeparator); } }",
        "class T { void m() { sink(StandardCharsets.UTF_8); } }",
        "class T { void m() { sink(Integer.MAX_VALUE); } }",
        "import java.util.concurrent.TimeUnit; class T { void m() { sink(TimeUnit.SECONDS); } }",
    ] {
        assert!(safe(src, false), "{src}");
    }
}

#[test]
fn assignments_in_conditionally_evaluated_expressions_do_not_replace_the_value() {
    for body in [
        "boolean ok = check() && (param = \"fixed\") != null; sink(param);",
        "boolean ok = check() || (param = \"fixed\") != null; sink(param);",
        "String q = check() ? (param = \"fixed\") : \"other\"; sink(param);",
    ] {
        assert!(!safe(&method(body), false), "{body}");
    }
    // Always evaluated: the replacement stands.
    assert!(safe(
        &method("String p2 = param; p2 = \"fixed\"; sink(p2);"),
        false
    ));
    assert!(safe(
        &method("boolean ok = true && (param = \"fixed\") != null; sink(param);"),
        false
    ));
}

#[test]
fn fields_and_overridable_methods_are_not_trusted_state() {
    // A field assigned here can be changed by the call before the read.
    assert!(!safe(
        "class T { String cmd; void m() { cmd = \"ls\"; reload(); sink(cmd); } }",
        false
    ));
    // A local cannot.
    assert!(safe(
        "class T { void m() { String cmd = \"ls\"; reload(); sink(cmd); } }",
        false
    ));
    // A private helper is read; an overridable one is not (a subclass elsewhere may replace it).
    assert!(safe(
        "class T { void m() { sink(name()); } private String name() { return \"ls\"; } }",
        false
    ));
    assert!(!safe(
        "class T { void m() { sink(name()); } String name() { return \"ls\"; } }",
        false
    ));
    // A same-named method of another class is not the one being called.
    assert!(!safe(
        "class T { void m() { sink(name()); } } class U { private String name() { return \"ls\"; } }",
        false
    ));
}

#[test]
fn constant_folding_follows_java_semantics() {
    // String `==` compares references: a built string is not the literal.
    assert!(!safe(
        "class T { void m(HttpServletRequest req) { String a = \"x\"; String b = a + \"y\"; String r; if (b == \"xy\") { r = \"safe\"; } else { r = req.getParameter(\"q\"); } sink(r); } }",
        false
    ));
    // Ints wrap at 32 bits: this condition is false, not true.
    assert!(!safe(
        "class T { void m(HttpServletRequest req) { String r; if (2147483647 + 1 > 0) { r = \"safe\"; } else { r = req.getParameter(\"q\"); } sink(r); } }",
        false
    ));
}

// ── constants declared in other files of the project ───────────────────

/// Is `sink(..)` in `main` (written as `app/T.java`) safe when the other
/// `(path, source)` files are part of the scanned project?
fn safe_with_project(files: &[(&str, &str)], main: &str) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for (rel, text) in files.iter().chain(std::iter::once(&("app/T.java", main))) {
        let path = dir.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        paths.push(path);
    }
    let index = Arc::new(JavaProjectIndex::build(&paths, 1 << 20).with_complete(true));
    let _guard = install_project_index(index);
    safe(main, false)
}

fn main_with(imports: &str, body: &str) -> String {
    format!(
        "package app; {imports} class T {{ void m(HttpServletRequest req) {{ String param = req.getParameter(\"x\"); {body} }} }}"
    )
}

const CONSTS: (&str, &str) = (
    "lib/Consts.java",
    "package lib; public class Consts { public static final String DIR = \"/srv/data/\"; public static final String NAME = DIR + \"name\"; public static final int SIZE = 4 * 1024; }",
);

#[test]
fn a_static_final_constant_of_a_class_in_another_file_is_safe() {
    for (imports, body) in [
        ("import lib.Consts;", "sink(Consts.DIR);"),
        ("import lib.Consts;", "sink(Consts.NAME);"),
        (
            "import lib.Consts;",
            "sink(Consts.DIR + \"a\" + Consts.SIZE);",
        ),
        ("import lib.*;", "sink(Consts.DIR);"),
        ("", "sink(lib.Consts.DIR);"),
        ("", "sink(lib.Consts.NAME);"),
    ] {
        let m = main_with(imports, body);
        assert!(safe_with_project(&[CONSTS], &m), "{m}");
    }
    // The same package needs no import.
    let same = (
        "app/Consts.java",
        "package app; public class Consts { public static final String DIR = \"/srv\"; }",
    );
    let m = main_with("", "sink(Consts.DIR);");
    assert!(safe_with_project(&[same], &m), "{m}");
}

#[test]
fn the_unsafe_twins_of_a_cross_file_constant_stay_unknown() {
    let twins: &[(&str, &str)] = &[
        // Not final: another class may assign request data to it.
        (
            "package lib; public class Consts { public static String DIR = \"/srv\"; }",
            "sink(Consts.DIR);",
        ),
        // Final, but the initialiser reads the environment.
        (
            "package lib; public class Consts { public static final String DIR = System.getenv(\"D\"); }",
            "sink(Consts.DIR);",
        ),
        // Final, but a call to a project helper.
        (
            "package lib; public class Consts { public static final String DIR = Helpers.read(); }",
            "sink(Consts.DIR);",
        ),
        // A blank final is set by an initialiser block.
        (
            "package lib; public class Consts { public static final String DIR; static { DIR = System.getenv(\"D\"); } }",
            "sink(Consts.DIR);",
        ),
        // A chain whose last link is unsafe.
        (
            "package lib; public class Consts { static final String BASE = System.getenv(\"D\"); public static final String DIR = BASE + \"/x\"; }",
            "sink(Consts.DIR);",
        ),
        // A reference cycle is not a value.
        (
            "package lib; public class Consts { public static final String A = B; public static final String B = A; }",
            "sink(Consts.A);",
        ),
        // Mutable objects keep their contents open to change.
        (
            "package lib; public class Consts { public static final String[] ARGS = {\"a\"}; }",
            "sink(Consts.ARGS);",
        ),
        (
            "package lib; public class Consts { public static final StringBuilder SB = new StringBuilder(\"a\"); }",
            "sink(Consts.SB);",
        ),
        // Not an UPPER_SNAKE name.
        (
            "package lib; public class Consts { public static final String dir = \"/srv\"; }",
            "sink(Consts.dir);",
        ),
        // The field does not exist there.
        (
            "package lib; public class Consts { public static final String DIR = \"/srv\"; }",
            "sink(Consts.OTHER);",
        ),
    ];
    for (consts, body) in twins {
        let m = main_with("import lib.Consts;", body);
        assert!(
            !safe_with_project(&[("lib/Consts.java", consts)], &m),
            "{consts} / {body}"
        );
    }
}

#[test]
fn a_name_assigned_anywhere_in_the_project_is_not_a_constant() {
    let writer = (
        "lib/Writer.java",
        "package lib; class Writer { void set(String v) { Consts.DIR = v; } }",
    );
    let m = main_with("import lib.Consts;", "sink(Consts.DIR);");
    assert!(safe_with_project(&[CONSTS], &m));
    assert!(!safe_with_project(&[CONSTS, writer], &m));
    let incr = (
        "lib/Counter.java",
        "package lib; class Counter { void bump() { Consts.SIZE++; } }",
    );
    let m = main_with("import lib.Consts;", "sink(Consts.SIZE);");
    assert!(!safe_with_project(&[CONSTS, incr], &m));
}

#[test]
fn a_class_name_that_is_not_unique_or_not_visible_stays_unknown() {
    let safe_a = (
        "a/Consts.java",
        "package a; public class Consts { public static final String DIR = \"/srv\"; }",
    );
    let unsafe_b = (
        "b/Consts.java",
        "package b; public class Consts { public static final String DIR = System.getenv(\"D\"); }",
    );
    let body = "sink(Consts.DIR);";
    // An explicit import picks one class: the safe one, then the unsafe one.
    assert!(safe_with_project(
        &[safe_a, unsafe_b],
        &main_with("import a.Consts;", body)
    ));
    assert!(!safe_with_project(
        &[safe_a, unsafe_b],
        &main_with("import b.Consts;", body)
    ));
    // Two wildcard imports that both provide the name: ambiguous.
    assert!(!safe_with_project(
        &[safe_a, unsafe_b],
        &main_with("import a.*; import b.*;", body)
    ));
    let both_safe_b = (
        "b/Consts.java",
        "package b; public class Consts { public static final String DIR = \"/tmp\"; }",
    );
    assert!(!safe_with_project(
        &[safe_a, both_safe_b],
        &main_with("import a.*; import b.*;", body)
    ));
    // Without any import the name may be a library class.
    assert!(!safe_with_project(&[safe_a], &main_with("", body)));
    // A class from a library is not the scanned one of the same name.
    assert!(!safe_with_project(
        &[safe_a],
        &main_with("import org.other.Consts;", body)
    ));
    // A name that resolves to nothing.
    assert!(!safe_with_project(
        &[CONSTS],
        &main_with("import lib.*;", "sink(Missing.DIR);")
    ));
}

#[test]
fn a_type_declared_in_the_scanned_file_hides_a_project_class_of_the_same_name() {
    let m = "package app; import lib.Consts; class T { interface Consts { String DIR = System.getenv(\"D\"); } void m() { sink(Consts.DIR); } }";
    assert!(!safe_with_project(&[CONSTS], m));
    let m = "package app; import lib.Consts; class T { interface Consts { String DIR = \"/srv\"; } void m() { sink(Consts.DIR); } }";
    assert!(safe_with_project(&[CONSTS], m));
}

#[test]
fn interface_and_enum_constants_of_other_files() {
    let iface = (
        "lib/Limits.java",
        "package lib; public interface Limits { String ROOT = \"/srv\"; int MAX = 10; }",
    );
    let iface_bad = (
        "lib/Limits.java",
        "package lib; public interface Limits { String ROOT = System.getenv(\"R\"); }",
    );
    let en = (
        "lib/Mode.java",
        "package lib; public enum Mode { READ, WRITE(\"w\"); Mode() {} Mode(String s) {} }",
    );
    let m = main_with("import lib.Limits;", "sink(Limits.ROOT);");
    assert!(safe_with_project(&[iface], &m));
    assert!(!safe_with_project(&[iface_bad], &m));
    let m = main_with("import lib.Mode;", "sink(Mode.READ); sink(Mode.WRITE);");
    assert!(safe_with_project(&[en], &m));
    // A name the enum does not declare is not a constant.
    let m = main_with("import lib.Mode;", "sink(Mode.OTHER);");
    assert!(!safe_with_project(&[en], &m));
}

#[test]
fn nested_classes_of_other_files() {
    let outer = (
        "lib/Outer.java",
        "package lib; public class Outer { public static class Inner { public static final String DIR = \"/srv\"; public static String BAD = \"x\"; } }",
    );
    let m = main_with("import lib.Outer;", "sink(Outer.Inner.DIR);");
    assert!(safe_with_project(&[outer], &m));
    let m = main_with("import lib.Outer;", "sink(Outer.Inner.BAD);");
    assert!(!safe_with_project(&[outer], &m));
    let m = main_with("import lib.Outer.Inner;", "sink(Inner.DIR);");
    assert!(safe_with_project(&[outer], &m));
}

#[test]
fn inherited_constants_follow_the_supertypes() {
    let base = (
        "lib/Base.java",
        "package lib; public class Base { protected static final String ROOT = \"/srv\"; protected static String LOOSE = \"x\"; }",
    );
    let m = "package app; import lib.Base; class T extends Base { void m() { sink(ROOT); } }";
    assert!(safe_with_project(&[base], m));
    let m = "package app; import lib.Base; class T extends Base { void m() { sink(T.ROOT); } }";
    assert!(safe_with_project(&[base], m));
    let m = "package app; import lib.Base; class T extends Base { void m() { sink(LOOSE); } }";
    assert!(!safe_with_project(&[base], m));
    // Two interfaces that both declare the name: not resolvable.
    let i1 = (
        "lib/I1.java",
        "package lib; public interface I1 { String ROOT = \"/a\"; }",
    );
    let i2 = (
        "lib/I2.java",
        "package lib; public interface I2 { String ROOT = \"/b\"; }",
    );
    let m = "package app; import lib.*; abstract class T implements I1, I2 { void m() { sink(ROOT); } }";
    assert!(!safe_with_project(&[i1, i2], m));
    // A supertype from a library, or one that is not scanned, gives nothing.
    let m = "package app; import org.other.Base; class T extends Base { void m() { sink(ROOT); } }";
    assert!(!safe_with_project(&[base], m));
    // A parameter of the same name still shadows the inherited field.
    let m = "package app; import lib.Base; class T extends Base { void m(String ROOT) { sink(ROOT); } }";
    assert!(!safe_with_project(&[base], m));
}

#[test]
fn static_imports_of_scanned_classes_are_read() {
    let m = main_with("import static lib.Consts.DIR;", "sink(DIR);");
    assert!(safe_with_project(&[CONSTS], &m));
    let m = main_with("import static lib.Consts.*;", "sink(DIR);");
    assert!(safe_with_project(&[CONSTS], &m));
    let bad = (
        "lib/Consts.java",
        "package lib; public class Consts { public static String DIR = \"/srv\"; public static final String ENV = System.getenv(\"E\"); }",
    );
    let m = main_with("import static lib.Consts.DIR;", "sink(DIR);");
    assert!(!safe_with_project(&[bad], &m));
    let m = main_with("import static lib.Consts.ENV;", "sink(ENV);");
    assert!(!safe_with_project(&[bad], &m));
    let m = main_with("import static lib.Consts.*;", "sink(ENV);");
    assert!(!safe_with_project(&[bad], &m));
    // A wildcard that provides nothing named so is not a constant.
    let m = main_with("import static lib.Consts.*;", "sink(MISSING);");
    assert!(!safe_with_project(&[CONSTS], &m));
}

#[test]
fn trusted_jdk_calls_in_an_initialiser_are_read_like_in_the_same_file() {
    let paths = (
        "lib/Paths2.java",
        "package lib; import java.io.File; public class Paths2 { public static final String HOME = System.getProperty(\"user.dir\") + File.separator; public static final String DATA = HOME + \"data\" + File.separator; }",
    );
    let m = main_with("import lib.Paths2;", "sink(Paths2.DATA);");
    assert!(safe_with_project(&[paths], &m));
    // Request data in the argument of the same call is not trusted.
    let bad = (
        "lib/Paths2.java",
        "package lib; public class Paths2 { public static final String DATA = System.getProperty(Helpers.key()) + \"x\"; }",
    );
    assert!(!safe_with_project(&[bad], &m));
}

#[test]
fn a_file_the_index_could_not_read_makes_its_class_name_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a/Consts.java");
    let big = dir.path().join("big/Consts.java");
    std::fs::create_dir_all(a.parent().unwrap()).unwrap();
    std::fs::create_dir_all(big.parent().unwrap()).unwrap();
    std::fs::write(
        &a,
        "package a; public class Consts { public static final String DIR = \"/srv\"; }",
    )
    .unwrap();
    std::fs::write(&big, format!("package big; // {}\n", "x".repeat(400))).unwrap();
    // The size limit leaves the second file unindexed: its stem may be a
    // class that also answers to `Consts` in package `big`.
    let index = Arc::new(JavaProjectIndex::build(&[a, big], 300));
    let _guard = install_project_index(index);
    let same = "package a; class T { void m() { sink(Consts.DIR); } }";
    assert!(!safe(same, false));
    let imported = "package app; import a.Consts; class T { void m() { sink(Consts.DIR); } }";
    assert!(safe(imported, false));
}

#[test]
fn an_oversized_file_makes_every_name_possibly_shadowed() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a/Consts.java");
    let big = dir.path().join("big/Huge.java");
    std::fs::create_dir_all(a.parent().unwrap()).unwrap();
    std::fs::create_dir_all(big.parent().unwrap()).unwrap();
    std::fs::write(
        &a,
        "package a; public class Consts { public static final String DIR = \"/srv\"; }",
    )
    .unwrap();
    // The class sits inside the readable prefix; the tail is never loaded.
    std::fs::write(
        &big,
        format!(
            "package big; class Consts {{}}\n// {}\nclass Tail {{}}",
            "x".repeat(400)
        ),
    )
    .unwrap();
    let index = JavaProjectIndex::build(&[a, big], 300);
    let ctx = ImportCtx::default();
    assert!(index.may_be_project_type(&ctx, "Consts"));
    // The tail is never read, so any name may be declared there: fail closed.
    assert!(index.may_be_project_type(&ctx, "Tail"));
    assert!(index.may_hide_package(&ctx, "java"));
    // A file the index left out means an absent name proves nothing, whatever the caller says.
    assert!(!index.with_complete(true).is_complete());
}
