//! Which receivers of an HTML-encoder call keep the library-name trust. A qualified call such
//! as `Esc.escapeHtml(x)` is trusted only when the qualifier is a known encoder class (exact fully qualified name);
//! a class of this file or project is judged by its body. See `docs/precision.md`.

use super::*;
use crate::rules::java_scope::declared_type_at_strict;

/// Exact fully qualified names of the encoder classes whose HTML/XML/JavaScript encoders are
/// trusted by method name. A package prefix is not enough (a project may define a class in a
/// library's package), and an import only vouches for the one simple name it binds.
pub(crate) const ENCODER_FQNS: &[&str] = &[
    "org.owasp.encoder.Encode",
    "org.owasp.encoder.Encoders",
    "org.owasp.esapi.ESAPI",
    "org.owasp.esapi.Encoder",
    "org.apache.commons.text.StringEscapeUtils",
    "org.apache.commons.lang3.StringEscapeUtils",
    "org.apache.commons.lang.StringEscapeUtils",
    "org.apache.struts.util.ResponseUtils",
    "org.apache.taglibs.standard.tag.common.core.Util",
    "org.apache.wicket.util.string.Strings",
    "org.springframework.web.util.HtmlUtils",
    "org.springframework.web.util.JavaScriptUtils",
    "org.unbescape.html.HtmlEscape",
    "org.unbescape.xml.XmlEscape",
    "com.google.common.html.HtmlEscapers",
    "com.google.common.xml.XmlEscapers",
    "com.google.gwt.safehtml.shared.SafeHtmlUtils",
    "org.jsoup.nodes.Entities",
];

/// Simple names of the encoder classes, trusted when no import or project class says otherwise.
const ENCODER_CLASSES: &[&str] = &[
    "Encode",
    "Encoder",
    "Encoders",
    "ESAPI",
    "HtmlUtils",
    "StringEscapeUtils",
    "HtmlEscape",
    "HtmlEscapers",
    "XmlEscape",
    "XmlEscapers",
    "JavaScriptUtils",
    "Entities",
];

impl<'a> Interp<'a> {
    /// Whether an encoder-named call on `obj` is trusted by its name. A call without receiver
    /// or on `this` is decided by the caller (same-file methods are judged by their body).
    pub(super) fn encoder_receiver_trusted(&self, obj: Option<Node<'a>>) -> bool {
        let Some(o) = obj else {
            return true;
        };
        if o.kind() == "this" {
            return true;
        }
        let text: String = self.text(o).split_whitespace().collect();
        let path = text.split(['(', '[']).next().unwrap_or("");
        let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
        let Some(ty_at) = segs
            .iter()
            .position(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
        else {
            // A variable such as `encoder`: judged by its declared type.
            return match segs.as_slice() {
                [var] if o.kind() == "identifier" => declared_type_at_strict(o, var, self.src)
                    .is_some_and(|t| self.encoder_type_trusted("", &t)),
                _ => false,
            };
        };
        self.encoder_type_trusted(&segs[..ty_at].join("."), segs[ty_at])
    }

    fn encoder_type_trusted(&self, package: &str, simple: &str) -> bool {
        if !package.is_empty() {
            // A fully qualified type is judged on its own name only, never on an import of
            // the same simple name.
            let fqn = format!("{package}.{simple}");
            if !ENCODER_FQNS.contains(&fqn.as_str()) {
                return false;
            }
            // A class of this file in that package, or of the scanned project with that exact
            // name, shadows the library and is judged by its body.
            if self.import_ctx().package == package
                && (self.class_declared_in_file(simple)
                    || self.interface_or_enum_declared_in_file(simple))
            {
                return false;
            }
            // In an expression a variable beats a type beats a package (JLS 6.4.2): a project
            // type or variable named `org`, `owasp`... obscures the package segment. Only an index
            // of the whole scan root can show there is none, so the qualified form needs a
            // complete index (a single-type import stays trusted: it resolves by canonical name).
            let Some(index) = &self.index else {
                return false;
            };
            if !index.is_complete()
                || index.resolve_type(self.import_ctx(), &fqn).is_some()
                || index.qualified_name_hidden(self.import_ctx(), &fqn)
            {
                return false;
            }
            let head = fqn.split('.').next().unwrap_or("");
            return !crate::rules::java_deser::declares_variable(self.root, self.src, head);
        }
        if self.class_declared_in_file(simple) || self.interface_or_enum_declared_in_file(simple) {
            return false;
        }
        if let Some(index) = &self.index {
            if index.resolve_type(self.import_ctx(), simple).is_some()
                || index.may_be_project_type(self.import_ctx(), simple)
            {
                return false;
            }
        }
        // The import list comes from the parse tree, which does not translate unicode escapes: an
        // escaped import is invisible, so no simple name is trusted in such a file.
        if self.src.contains("\\u") {
            return false;
        }
        match self.import_ctx().single_import(simple) {
            Some(full) => ENCODER_FQNS.contains(&full),
            // A name with no import may be a same-package project class: it is trusted only when
            // no index exists (single-file scan, documented gap) or the index is the whole project.
            None => {
                ENCODER_CLASSES.contains(&simple)
                    && self.index.as_ref().is_none_or(|ix| ix.is_complete())
            }
        }
    }

    /// `Class.encodeForHtml(x)` where `Class` is a scanned project class of another file: the value
    /// of its single static method of that name and arity, read from that file. `None` when the
    /// class, the method or the index is not there (the call then stays unknown).
    pub(super) fn project_encoder_body(
        &self,
        obj: Option<Node<'a>>,
        name: &str,
        args: &[Val],
        own_call: bool,
    ) -> Option<Val> {
        if !self.html || own_call || !HTML_ENCODERS.contains(&name) || self.depth >= MAX_DEPTH {
            return None;
        }
        let index = self.index.clone()?;
        let class = index.resolve_type(self.import_ctx(), self.text(obj?))?;
        let parsed = index.class_file(&class).and_then(|f| index.load(f))?;
        let simple = class.rsplit('.').next()?;
        let mut sub = Interp::new(
            &parsed.src,
            parsed.tree.root_node(),
            self.html,
            self.trusted_helpers.clone(),
        );
        sub.index = Some(index.clone());
        sub.depth = self.depth + 1;
        let Some(m) = sub.unique_method_in(simple, name, args.len()) else {
            return Some(Val::Maybe);
        };
        if !crate::rules::java_scope::has_modifier(m, &["static"]) {
            return None;
        }
        let v = sub.call_helper(m, args.to_vec());
        Some(if sub.aborted { Val::Maybe } else { v })
    }
}
