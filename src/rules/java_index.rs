//! A project-wide index of Java types and their fields.
//!
//! The flow interpreter in [`crate::rules::java_flow`] treats `Type.NAME` as a
//! constant only when it can read the declaration. When `Type` lives in another
//! file of the scanned project, this index says which class a simple name
//! denotes from the point of view of one file (package, imports, nesting) and
//! which fields that class declares, so the field's initialiser can be read in
//! its own file.
//!
//! Everything here is conservative: a name that resolves to no class, to
//! several classes, or to a class we may not have seen is reported as
//! unresolved, and the interpreter then treats the value as unknown.

use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tree_sitter::Node;

/// Parsed files kept for reading initialisers; the cache is bounded.
const PARSE_CACHE_LIMIT: usize = 32;
/// Supertype chains longer than this are not followed.
const MAX_SUPER_DEPTH: usize = 8;

const TYPE_DECLS: &[&str] = &[
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
];

/// What a file says about the names it can use: its package, imports and the
/// types it declares.
#[derive(Clone, Debug, Default)]
pub struct ImportCtx {
    pub package: String,
    /// Simple name -> fully qualified name, from `import a.b.C;`.
    single: HashMap<String, String>,
    /// Packages or types imported with `import a.b.*;`.
    on_demand: Vec<String>,
    /// Member name -> class names, from `import static a.b.C.NAME;`.
    static_single: HashMap<String, Vec<String>>,
    /// Classes imported with `import static a.b.C.*;`.
    static_on_demand: Vec<String>,
    /// Simple name -> declared types of this file (nested ones included).
    local_types: HashMap<String, Vec<String>>,
}

impl ImportCtx {
    pub fn from_tree(root: Node<'_>, src: &str) -> Self {
        let mut ctx = ImportCtx::default();
        let mut c = root.walk();
        for n in root.named_children(&mut c) {
            let text = &src[n.byte_range()];
            match n.kind() {
                "package_declaration" => {
                    ctx.package = text
                        .trim_start_matches("package")
                        .trim_end_matches(';')
                        .split_whitespace()
                        .collect::<String>();
                }
                "import_declaration" => ctx.add_import(text),
                _ => {}
            }
        }
        let mut decls = Vec::new();
        collect_types(root, src, &ctx.package, true, &mut decls);
        for d in decls {
            ctx.local_types.entry(d.simple).or_default().push(d.fqn);
        }
        ctx
    }

    fn add_import(&mut self, text: &str) {
        let body = text
            .trim()
            .trim_start_matches("import")
            .trim_end_matches(';');
        let mut words = body.split_whitespace().peekable();
        let is_static = words.peek() == Some(&"static");
        if is_static {
            words.next();
        }
        let path: String = words.collect();
        if path.is_empty() {
            return;
        }
        if let Some(prefix) = path.strip_suffix(".*") {
            if is_static {
                self.static_on_demand.push(prefix.to_string());
            } else {
                self.on_demand.push(prefix.to_string());
            }
            return;
        }
        let Some((owner, last)) = path.rsplit_once('.') else {
            return;
        };
        if is_static {
            self.static_single
                .entry(last.to_string())
                .or_default()
                .push(owner.to_string());
        } else {
            self.single.insert(last.to_string(), path.clone());
        }
    }

    /// The fully qualified name of `import a.b.Name;`.
    pub fn single_import(&self, name: &str) -> Option<&str> {
        self.single.get(name).map(String::as_str)
    }

    /// Classes named by `import static ...Class.name;`.
    pub fn static_import_classes(&self, name: &str) -> &[String] {
        self.static_single.get(name).map_or(&[], |v| v.as_slice())
    }

    /// Packages or types imported with `import a.b.*;`.
    pub fn on_demand_imports(&self) -> &[String] {
        &self.on_demand
    }

    /// True when this file declares a type (nested ones included) named `name`.
    pub fn declares_type(&self, name: &str) -> bool {
        self.local_types.contains_key(name)
    }

    /// Classes imported with `import static ...Class.*;`.
    pub fn static_on_demand_classes(&self) -> &[String] {
        &self.static_on_demand
    }
}

/// The file stem plus every identifier that follows a `class`, `interface`, `enum` or `record`
/// token in unparsed `source`: a type the indexer cannot read may declare any of them (a
/// non-public class with another name than the file). Comments and string or char literals are
/// blanked first (`class /* c */ Hidden` still names `Hidden`, `// class Foo` names nothing); an
/// unterminated one is kept as text, so a stray quote can only add names, never hide one.
fn shadowed_names(stem: String, source: &str) -> Vec<String> {
    let mut names = vec![stem];
    // Unicode escapes are translated before lexing (JLS 3.3), so the keyword and the name may
    // be spelled with them. The raw text is scanned too: the result only ever gains names.
    let translated = translate_unicode_escapes(source);
    for text in [source, translated.as_str()] {
        let mut after_keyword = false;
        let plain = strip_comments_and_literals(text);
        for tok in plain.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$')) {
            if tok.is_empty() {
                continue;
            }
            if after_keyword {
                names.push(tok.to_string());
            }
            after_keyword = matches!(tok, "class" | "interface" | "enum" | "record");
        }
    }
    names.sort();
    names.dedup();
    names
}

/// `source` with Java unicode escapes translated (JLS 3.3): a `\` preceded by an even number of
/// contiguous `\`, then one or more `u`, then four hex digits, stands for that UTF-16 code unit.
/// javac does this before lexing, so `class Hidden` declares a class. An escape that is
/// malformed, or that names a surrogate, stays as text: the caller only ever gains names.
pub(crate) fn translate_unicode_escapes(source: &str) -> String {
    if !source.contains("\\u") {
        return source.to_string();
    }
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut backslashes = 0usize; // contiguous raw backslashes just before `i`
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && backslashes.is_multiple_of(2) {
            let mut j = i + 1;
            while j < chars.len() && chars[j] == 'u' {
                j += 1;
            }
            if j > i + 1 && j + 4 <= chars.len() {
                let hex: String = chars[j..j + 4].iter().collect();
                if hex.chars().all(|h| h.is_ascii_hexdigit()) {
                    if let Some(t) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(t);
                        backslashes = 0;
                        i = j + 4;
                        continue;
                    }
                }
            }
        }
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
        out.push(c);
        i += 1;
    }
    out
}

/// `source` with every comment and string, text-block and char literal replaced by a space.
fn strip_comments_and_literals(source: &str) -> String {
    let b = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut start = 0; // start of the pending plain text
    while i < b.len() {
        let rest = &source[i..];
        let len = if rest.starts_with("//") {
            Some(rest.find('\n').map_or(rest.len(), |n| n + 1))
        } else if let Some(body) = rest.strip_prefix("/*") {
            body.find("*/").map(|n| n + 4)
        } else if let Some(body) = rest.strip_prefix("\"\"\"") {
            body.find("\"\"\"").map(|n| n + 6)
        } else if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let mut j = i + 1;
            let mut closed = None;
            while j < b.len() && b[j] != b'\n' {
                if b[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if b[j] == q {
                    closed = Some(j + 1 - i);
                    break;
                }
                j += 1;
            }
            closed
        } else {
            None
        };
        match len {
            Some(n) => {
                out.push_str(&source[start..i]);
                out.push(' ');
                i += n;
                start = i;
            }
            None => {
                i += 1;
                while i < b.len() && !source.is_char_boundary(i) {
                    i += 1;
                }
            }
        }
    }
    out.push_str(&source[start.min(source.len())..]);
    out
}

struct TypeDecl<'t> {
    simple: String,
    fqn: String,
    node: Node<'t>,
    /// Declared as a member of the file or of another member type, not inside
    /// a method or an initialiser.
    member: bool,
}

/// Every type declaration of the file. Member types get `pkg.Outer.Inner`
/// names; a type declared inside a method or expression gets a name that never
/// matches an indexed class (it can still shadow one).
fn collect_types<'t>(
    node: Node<'t>,
    src: &str,
    prefix: &str,
    member: bool,
    out: &mut Vec<TypeDecl<'t>>,
) {
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if TYPE_DECLS.contains(&child.kind()) {
            let Some(name) = child
                .child_by_field_name("name")
                .map(|n| src[n.byte_range()].to_string())
            else {
                continue;
            };
            let fqn = if member {
                join(prefix, &name)
            } else {
                join(prefix, &format!("#local#{name}"))
            };
            out.push(TypeDecl {
                simple: name,
                fqn: fqn.clone(),
                node: child,
                member,
            });
            collect_types(child, src, &fqn, member, out);
        } else if matches!(
            child.kind(),
            "class_body" | "interface_body" | "enum_body" | "enum_body_declarations"
        ) {
            collect_types(child, src, prefix, member, out);
        } else if child.named_child_count() > 0 {
            collect_types(child, src, prefix, false, out);
        }
    }
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

#[derive(Clone, Debug)]
pub struct FieldFacts {
    /// `static final`, an interface field, or an enum constant.
    pub constant: bool,
    /// Declared with an immutable value type (a string, a primitive or its
    /// box, a file or path). A mutable object stored in a constant can still be
    /// changed through its methods, so those stay unknown.
    pub value_type: bool,
    pub enum_constant: bool,
    /// Byte range of the initialiser in the declaring file.
    pub init: Option<(usize, usize)>,
}

#[derive(Debug)]
pub struct ClassFacts {
    pub file: usize,
    pub fields: HashMap<String, FieldFacts>,
    /// Raw names of the superclass and implemented or extended interfaces.
    pub supers: Vec<String>,
}

pub struct Parsed {
    pub src: String,
    pub tree: tree_sitter::Tree,
}

pub struct JavaProjectIndex {
    files: Vec<(PathBuf, ImportCtx)>,
    classes: HashMap<String, ClassFacts>,
    /// Simple names that an unindexed file may also declare.
    shadowed: HashSet<String>,
    /// Names assigned, incremented or compound-assigned anywhere.
    assigned: HashSet<String>,
    parsed: Mutex<HashMap<usize, Arc<Parsed>>>,
    results: Mutex<HashMap<String, bool>>,
    /// True only when the indexed files are every Java file of the project the scan covers (a full
    /// directory walk with no exclusions or skipped files). Only then does a name that is absent
    /// from the index prove that no project class has it.
    complete: bool,
    /// A file was too large, unreadable or unparseable: absent names prove nothing.
    unindexed: bool,
    /// A file was only partly read or not at all (oversized or unreadable): it may declare any
    /// package or type name, so every name may be shadowed.
    partial: bool,
}

/// What one file contributed.
struct FileFacts {
    path: PathBuf,
    ctx: ImportCtx,
    classes: Vec<(String, Vec<String>, HashMap<String, FieldFacts>)>,
    assigned: Vec<String>,
    /// Type names found by a lexical scan, for a file written with unicode escapes (tree-sitter does
    /// not translate them, so the parsed names may be wrong).
    lexical_shadow: Vec<String>,
}

impl JavaProjectIndex {
    /// Declare the index complete: its files are the whole project (see the `complete` field).
    pub fn with_complete(mut self, complete: bool) -> Self {
        self.complete = complete;
        self
    }

    /// True when an absent name proves that no project class has it.
    pub fn is_complete(&self) -> bool {
        self.complete && !self.unindexed
    }

    /// Index the files. A file that cannot be read or parsed is not skipped
    /// silently: its stem is recorded so a name it probably declares is never
    /// resolved to another class.
    pub fn build(paths: &[PathBuf], max_file_size: u64) -> Self {
        let unreadable = std::sync::atomic::AtomicBool::new(false);
        let results: Vec<Result<FileFacts, Vec<String>>> = paths
            .par_iter()
            .map(|path| {
                let stem = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let too_big = std::fs::metadata(path).map_or(true, |m| m.len() > max_file_size);
                if too_big {
                    // Never read past the scan size limit, and never claim coverage of a
                    // prefix: the index is marked partial, so any name may be shadowed.
                    unreadable.store(true, std::sync::atomic::Ordering::Relaxed);
                    return Err(vec![stem]);
                }
                let source = match std::fs::read_to_string(path) {
                    Ok(source) => source,
                    // Not valid UTF-8 (or unreadable): scan the bytes lossily.
                    Err(_) => match std::fs::read(path) {
                        Ok(bytes) => {
                            return Err(shadowed_names(stem, &String::from_utf8_lossy(&bytes)))
                        }
                        Err(_) => {
                            unreadable.store(true, std::sync::atomic::Ordering::Relaxed);
                            return Err(vec![stem]);
                        }
                    },
                };
                let Some(tree) = crate::engine::parser::parse_file(&source, crate::Language::Java)
                else {
                    return Err(shadowed_names(stem, &source));
                };
                let mut facts = extract(path, &source, tree.root_node());
                if source.contains("\\u") {
                    facts.lexical_shadow = shadowed_names(stem, &source);
                }
                Ok(facts)
            })
            .collect();
        let partial = unreadable.load(std::sync::atomic::Ordering::Relaxed);
        let mut idx = JavaProjectIndex {
            files: Vec::new(),
            classes: HashMap::new(),
            shadowed: HashSet::new(),
            assigned: HashSet::new(),
            parsed: Mutex::new(HashMap::new()),
            results: Mutex::new(HashMap::new()),
            complete: false,
            unindexed: results.iter().any(|r| r.is_err()),
            partial,
        };
        // Two declarations of one qualified name (a duplicate or a generated
        // copy) make that class unknowable.
        let mut seen: HashSet<String> = HashSet::new();
        let mut duplicated: HashSet<String> = HashSet::new();
        for r in results {
            match r {
                Err(names) => idx.shadowed.extend(names),
                Ok(f) => {
                    let file = idx.files.len();
                    for (fqn, supers, fields) in f.classes {
                        if !seen.insert(fqn.clone()) {
                            duplicated.insert(fqn.clone());
                        }
                        idx.classes.insert(
                            fqn,
                            ClassFacts {
                                file,
                                fields,
                                supers,
                            },
                        );
                    }
                    idx.assigned.extend(f.assigned);
                    idx.shadowed.extend(f.lexical_shadow);
                    idx.files.push((f.path, f.ctx));
                }
            }
        }
        for fqn in duplicated {
            idx.classes.remove(&fqn);
            if let Some(simple) = fqn.rsplit('.').next() {
                idx.shadowed.insert(simple.to_string());
            }
        }
        idx
    }

    /// The fully qualified class `text` (`Type`, `Outer.Inner`, `pkg.Type`)
    /// denotes in a file with context `ctx`, or `None` when it is not a
    /// scanned class or the name could mean something else.
    pub fn resolve_type(&self, ctx: &ImportCtx, text: &str) -> Option<String> {
        let text: String = text
            .split('<')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let mut parts = text.split('.');
        let head = parts.next().filter(|h| !h.is_empty())?;
        let mut cur = if head.starts_with(|c: char| c.is_ascii_lowercase()) {
            // A qualified name: the longest package prefix that names a class.
            let all: Vec<&str> = text.split('.').collect();
            let mut found = None;
            for n in 1..=all.len() {
                let cand = all[..n].join(".");
                if self.classes.contains_key(&cand) {
                    found = Some((cand, n));
                    break;
                }
            }
            let (cand, n) = found?;
            for _ in 1..n {
                parts.next();
            }
            cand
        } else {
            self.resolve_simple(ctx, head)?
        };
        for p in parts {
            cur = format!("{cur}.{p}");
            if !self.classes.contains_key(&cur) {
                return None;
            }
        }
        self.classes.contains_key(&cur).then_some(cur)
    }

    /// True when the simple `name` may denote a scanned class although `resolve_type` returns
    /// `None` for it: the name is shadowed (a duplicated qualified name, or a file the indexer
    /// could not read), several wildcard-imported packages hold a class of that name, a local
    /// type of the file is ambiguous, or an implicit-import name clashes with a project class.
    pub fn may_be_project_type(&self, ctx: &ImportCtx, name: &str) -> bool {
        if self.partial || self.shadowed.contains(name) {
            return true;
        }
        if let Some(local) = ctx.local_types.get(name) {
            return !matches!(local.as_slice(), [one] if self.classes.contains_key(one));
        }
        if ctx.single.contains_key(name) {
            return false;
        }
        let mut hits: Vec<&String> = ctx
            .on_demand
            .iter()
            .filter(|p| self.classes.contains_key(&join(p, name)))
            .collect();
        hits.sort();
        hits.dedup();
        hits.len() > 1 || (!hits.is_empty() && is_implicit_import(name))
    }

    /// True when a project class could be what the simple name `root` denotes at the head of a
    /// qualified name (`java.io...`): a same-package, imported or wildcard-imported class, or a
    /// file the index could not read. A type shadows a package of that name.
    pub fn may_hide_package(&self, ctx: &ImportCtx, root: &str) -> bool {
        self.partial
            || self.shadowed.contains(root)
            || ctx.single.contains_key(root)
            || self.classes.contains_key(&join(&ctx.package, root))
            || ctx
                .on_demand
                .iter()
                .any(|p| self.classes.contains_key(&join(p, root)))
    }

    /// True when a scanned project type could obscure a segment of the fully qualified name `fqn`
    /// in an expression (JLS 6.4.2: a variable beats a type beats a package): a type that the
    /// first segment may denote, or a project class whose qualified name is a proper prefix of
    /// `fqn` (a class `java.io` or `org.owasp`). An import is not affected, only an expression.
    pub fn qualified_name_hidden(&self, ctx: &ImportCtx, fqn: &str) -> bool {
        let segs: Vec<&str> = fqn.split('.').collect();
        let Some(head) = segs.first() else {
            return true;
        };
        if self.may_hide_package(ctx, head) {
            return true;
        }
        // A duplicated qualified name (two generated copies of `java.io`) is dropped from
        // `classes` and only its simple name is recorded in `shadowed`: check every segment.
        segs.iter().any(|s| self.shadowed.contains(*s))
            || (1..segs.len()).any(|n| self.classes.contains_key(&segs[..n].join(".")))
    }

    fn resolve_simple(&self, ctx: &ImportCtx, name: &str) -> Option<String> {
        if let Some(local) = ctx.local_types.get(name) {
            return match local.as_slice() {
                [one] if self.classes.contains_key(one) => Some(one.clone()),
                _ => None,
            };
        }
        if let Some(full) = ctx.single.get(name) {
            return self.classes.contains_key(full).then(|| full.clone());
        }
        if self.shadowed.contains(name) {
            return None;
        }
        let same = join(&ctx.package, name);
        if self.classes.contains_key(&same) {
            return Some(same);
        }
        let mut hits: Vec<String> = ctx
            .on_demand
            .iter()
            .map(|p| join(p, name))
            .filter(|f| self.classes.contains_key(f))
            .collect();
        hits.sort();
        hits.dedup();
        match hits.as_slice() {
            [one] if !is_implicit_import(name) => Some(one.clone()),
            _ => None,
        }
    }

    /// The classes, starting at `class` and walking its supertypes, whose own
    /// members include `name`. Several owners mean the name is ambiguous.
    pub fn field_owners(&self, class: &str, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        self.collect_owners(class, name, 0, &mut Vec::new(), &mut out);
        out.sort();
        out.dedup();
        out
    }

    fn collect_owners(
        &self,
        class: &str,
        name: &str,
        depth: usize,
        seen: &mut Vec<String>,
        out: &mut Vec<String>,
    ) {
        let Some(c) = self.classes.get(class) else {
            return;
        };
        if c.fields.contains_key(name) {
            out.push(class.to_string());
            return;
        }
        if depth >= MAX_SUPER_DEPTH || seen.iter().any(|s| s == class) {
            return;
        }
        seen.push(class.to_string());
        let ctx = &self.files[c.file].1;
        for s in &c.supers {
            if let Some(fqn) = self.resolve_type(ctx, s) {
                self.collect_owners(&fqn, name, depth + 1, seen, out);
            }
        }
        seen.pop();
    }

    pub fn field(&self, class: &str, name: &str) -> Option<&FieldFacts> {
        self.classes.get(class)?.fields.get(name)
    }

    pub fn class_file(&self, class: &str) -> Option<usize> {
        self.classes.get(class).map(|c| c.file)
    }

    /// Is `name` written to anywhere in the scanned project? A constant that
    /// something assigns (a blank final set in an initialiser, a field some
    /// other code writes) is not a constant.
    pub fn is_assigned(&self, name: &str) -> bool {
        self.assigned.contains(name)
    }

    pub fn path(&self, file: usize) -> &Path {
        &self.files[file].0
    }

    /// Read and parse a file again to evaluate an initialiser in it.
    pub fn load(&self, file: usize) -> Option<Arc<Parsed>> {
        if let Some(p) = self.parsed.lock().ok()?.get(&file) {
            return Some(p.clone());
        }
        let src = std::fs::read_to_string(self.path(file)).ok()?;
        let tree = crate::engine::parser::parse_file(&src, crate::Language::Java)?;
        let p = Arc::new(Parsed { src, tree });
        let mut cache = self.parsed.lock().ok()?;
        if cache.len() >= PARSE_CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(file, p.clone());
        Some(p)
    }

    pub fn cached_result(&self, key: &str) -> Option<bool> {
        self.results.lock().ok()?.get(key).copied()
    }

    pub fn store_result(&self, key: String, safe: bool) {
        if let Ok(mut r) = self.results.lock() {
            r.insert(key, safe);
        }
    }
}

fn is_implicit_import(name: &str) -> bool {
    matches!(
        name,
        "Object"
            | "String"
            | "Math"
            | "System"
            | "Integer"
            | "Long"
            | "Boolean"
            | "Character"
            | "Thread"
            | "Runtime"
            | "Process"
            | "Class"
            | "Number"
            | "Enum"
            | "Record"
            | "Double"
            | "Float"
            | "Short"
            | "Byte"
    )
}

/// Names of the supertypes in a type declaration's `extends`, `implements` and
/// `permits`-free clauses, or the type of an anonymous class.
pub fn super_types(decl: Node<'_>, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    if decl.kind() == "object_creation_expression" {
        if let Some(t) = decl.child_by_field_name("type") {
            out.push(src[t.byte_range()].to_string());
        }
        return out;
    }
    let mut c = decl.walk();
    for child in decl.named_children(&mut c) {
        match child.kind() {
            "superclass" | "super_interfaces" | "extends_interfaces" => {
                collect_type_names(child, src, &mut out)
            }
            _ => {}
        }
    }
    out
}

fn collect_type_names(node: Node<'_>, src: &str, out: &mut Vec<String>) {
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        match child.kind() {
            "type_identifier" | "scoped_type_identifier" => {
                out.push(src[child.byte_range()].to_string())
            }
            "generic_type" => {
                if let Some(first) = child.named_child(0) {
                    out.push(src[first.byte_range()].to_string());
                }
            }
            "type_list" => collect_type_names(child, src, out),
            _ => {}
        }
    }
}

fn is_value_type(ty: &str) -> bool {
    let base = ty.rsplit('.').next().unwrap_or(ty).trim();
    matches!(
        base,
        "String"
            | "int"
            | "long"
            | "short"
            | "byte"
            | "char"
            | "boolean"
            | "float"
            | "double"
            | "Integer"
            | "Long"
            | "Short"
            | "Byte"
            | "Character"
            | "Boolean"
            | "Float"
            | "Double"
            | "File"
            | "Path"
    )
}

fn extract(path: &Path, src: &str, root: Node<'_>) -> FileFacts {
    let ctx = ImportCtx::from_tree(root, src);
    let mut decls = Vec::new();
    collect_types(root, src, &ctx.package, true, &mut decls);
    let mut classes = Vec::new();
    for d in decls.iter().filter(|d| d.member) {
        classes.push((
            d.fqn.clone(),
            super_types(d.node, src),
            fields_of(d.node, src),
        ));
    }
    let mut assigned = Vec::new();
    walk(root, &mut |n| {
        let target = match n.kind() {
            "assignment_expression" => n.child_by_field_name("left"),
            "update_expression" => n.named_child(0),
            _ => None,
        };
        let Some(t) = target else { return };
        let name = match t.kind() {
            "identifier" => Some(&src[t.byte_range()]),
            "field_access" => t.child_by_field_name("field").map(|f| &src[f.byte_range()]),
            _ => None,
        };
        if let Some(name) = name {
            assigned.push(name.to_string());
        }
    });
    FileFacts {
        path: path.to_path_buf(),
        ctx,
        classes,
        assigned,
        lexical_shadow: Vec::new(),
    }
}

fn fields_of(decl: Node<'_>, src: &str) -> HashMap<String, FieldFacts> {
    let mut out: HashMap<String, FieldFacts> = HashMap::new();
    let interface = decl.kind() == "interface_declaration";
    let Some(body) = decl.child_by_field_name("body") else {
        return out;
    };
    let mut members = Vec::new();
    let mut c = body.walk();
    for m in body.named_children(&mut c) {
        if m.kind() == "enum_body_declarations" {
            let mut c2 = m.walk();
            members.extend(m.named_children(&mut c2));
        } else {
            members.push(m);
        }
    }
    for m in members {
        if m.kind() == "enum_constant" {
            if let Some(n) = m.child_by_field_name("name") {
                insert_field(
                    &mut out,
                    src[n.byte_range()].to_string(),
                    FieldFacts {
                        constant: true,
                        value_type: true,
                        enum_constant: true,
                        init: None,
                    },
                );
            }
            continue;
        }
        if !matches!(m.kind(), "field_declaration" | "constant_declaration") {
            continue;
        }
        let constant = interface
            || (crate::rules::java_scope::has_modifier(m, &["static"])
                && crate::rules::java_scope::has_modifier(m, &["final"]));
        let value_type = m
            .child_by_field_name("type")
            .is_some_and(|t| is_value_type(&src[t.byte_range()]));
        let mut c3 = m.walk();
        for d in m.children_by_field_name("declarator", &mut c3) {
            let Some(n) = d.child_by_field_name("name") else {
                continue;
            };
            // `int A[] = ...` declares an array whatever the base type says.
            let dims = d.child_by_field_name("dimensions").is_some();
            insert_field(
                &mut out,
                src[n.byte_range()].to_string(),
                FieldFacts {
                    constant,
                    value_type: value_type && !dims,
                    enum_constant: false,
                    init: d
                        .child_by_field_name("value")
                        .map(|v| (v.start_byte(), v.end_byte())),
                },
            );
        }
    }
    out
}

/// A second field of one name makes the name unknowable.
fn insert_field(out: &mut HashMap<String, FieldFacts>, name: String, f: FieldFacts) {
    use std::collections::hash_map::Entry;
    match out.entry(name) {
        Entry::Vacant(v) => {
            v.insert(f);
        }
        Entry::Occupied(mut o) => {
            o.insert(FieldFacts {
                constant: false,
                value_type: false,
                enum_constant: false,
                init: None,
            });
        }
    }
}

fn walk<'t>(node: Node<'t>, f: &mut impl FnMut(Node<'t>)) {
    f(node);
    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk(child, f);
    }
}

#[cfg(test)]
mod shadowed_names_tests {
    use super::{shadowed_names, translate_unicode_escapes};

    #[test]
    fn a_comment_between_keyword_and_name_does_not_hide_the_name() {
        let n = shadowed_names("F".into(), "class /* c */ Hidden {}\nenum // x\n Other {}");
        assert!(n.contains(&"Hidden".to_string()), "{n:?}");
        assert!(n.contains(&"Other".to_string()), "{n:?}");
        assert!(!n.contains(&"c".to_string()), "{n:?}");
    }

    #[test]
    fn words_in_comments_and_literals_name_nothing() {
        let src = "// class Bogus\n/* interface Fake */ String s = \"record Nope\"; char q = '\"'; class Real {}";
        let n = shadowed_names("F".into(), src);
        assert_eq!(n, vec!["F".to_string(), "Real".to_string()], "{n:?}");
    }

    #[test]
    fn unicode_escapes_in_keyword_and_name_are_translated() {
        // `@` stands for a backslash, so the escapes survive the way this file is written.
        let bs = |s: &str| s.replace('@', "\\");
        for src in [
            "@u0063lass Hidden {}",
            "class @u0048idden {}",
            "@uu0063lass Hidden {}",
            "@u0063@u006cass @u0048@u0069dden {}",
        ] {
            let n = shadowed_names("F".into(), &bs(src));
            assert!(n.contains(&"Hidden".to_string()), "{src}: {n:?}");
        }
    }

    #[test]
    fn an_escape_behind_an_odd_number_of_backslashes_is_not_translated() {
        // `@@u0048` is an escaped backslash followed by text, not a unicode escape.
        let t = translate_unicode_escapes(&"x@@u0048y @u0048".replace('@', "\\"));
        assert_eq!(t, "x\\\\u0048y H");
        // Malformed escapes stay as text.
        let t = translate_unicode_escapes(&"@u00zz @u12".replace('@', "\\"));
        assert_eq!(t, "\\u00zz \\u12");
    }

    #[test]
    fn an_unterminated_comment_keeps_its_text() {
        let n = shadowed_names("F".into(), "/* never closed class Late {}");
        assert!(n.contains(&"Late".to_string()), "{n:?}");
    }
}
