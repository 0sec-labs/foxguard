//! Constant-like `field_access` check shared with the Java pattern rules: whether
//! `Config.ROOT_DIR` names a `static final` field fixed in source. See `docs/precision.md`.

use super::*;

/// True when a `field_access` node (`Config.REMOTE_URL`, `this.ROOT_DIR`)
/// resolves to a `static final` (or interface/enum) field initialised from a
/// constant expression, either in this file or in the project index.
pub(crate) fn is_static_final_field_access(node: Node<'_>, src: &str) -> bool {
    let Some(f) = node
        .child_by_field_name("field")
        .map(|n| &src[n.byte_range()])
    else {
        return false;
    };
    if !is_constant_name(f) {
        return false;
    }
    let Some(o) = node.child_by_field_name("object") else {
        return false;
    };
    let mut root = node;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut interp = Interp::new(src, root, false, None);
    if o.kind() == "this" {
        return interp.resolve_field(node, f, None) == Some(Val::Safe);
    }
    let text = interp.text(o);
    let last = text.rsplit('.').next().unwrap_or("");
    if interp.class_declared_in_file(last) || interp.interface_or_enum_declared_in_file(last) {
        return interp.resolve_field(node, f, Some(last)) == Some(Val::Safe);
    }
    interp.project_qualified(text, f) == Some(Val::Safe)
}

impl<'a> Interp<'a> {
    /// A same-file interface or enum of this name: its fields are constants
    /// without a `static final` modifier.
    pub(super) fn interface_or_enum_declared_in_file(&self, ty: &str) -> bool {
        let mut found = false;
        walk(self.root, &mut |n| {
            if matches!(n.kind(), "interface_declaration" | "enum_declaration")
                && n.child_by_field_name("name")
                    .is_some_and(|x| self.text(x) == ty)
            {
                found = true;
            }
        });
        found
    }
}
