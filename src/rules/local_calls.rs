//! Evidence for review-only path and URL findings. This is not a taint
//! sanitizer: an incomplete file or an unseen external caller is possible.
use super::common::walk_tree;
use std::collections::HashMap;
use tree_sitter::Node;

struct Helper<'tree> {
    name: Node<'tree>,
    function: Node<'tree>,
    arguments: Vec<Node<'tree>>,
    escaped: bool,
}

pub(super) struct LocalCalls<'tree, 'src> {
    source: &'src str,
    helpers: HashMap<&'src str, Helper<'tree>>,
}

fn declaration(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    match node.kind() {
        "function_declaration" | "function_definition" => {
            Some((node.child_by_field_name("name")?, node))
        }
        "function_item" => {
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .any(|n| n.kind() == "visibility_modifier")
            {
                return None;
            }
            Some((node.child_by_field_name("name")?, node))
        }
        "lexical_declaration"
            if node.child(0)?.kind() == "const" && node.named_child_count() == 1 =>
        {
            let decl = node.named_child(0)?;
            let name = decl.child_by_field_name("name")?;
            let value = decl.child_by_field_name("value")?;
            (name.kind() == "identifier" && value.kind() == "arrow_function")
                .then_some((name, value))
        }
        _ => None,
    }
}

impl<'tree, 'src> LocalCalls<'tree, 'src> {
    pub(super) fn new(root: Node<'tree>, source: &'src str) -> Self {
        let mut result = Self {
            source,
            helpers: HashMap::new(),
        };
        if root.has_error() {
            return result;
        }
        let mut cursor = root.walk();
        let script = source.starts_with("#!")
            || (root.kind() == "module"
                && root.named_children(&mut cursor).any(|n| {
                    n.kind() == "if_statement"
                        && n.child_by_field_name("condition").is_some_and(|c| {
                            matches!(
                                &source[c.byte_range()],
                                "__name__ == \"__main__\"" | "__name__ == '__main__'"
                            )
                        })
                }));
        for node in root.named_children(&mut cursor) {
            let Some((name, function)) = declaration(node) else {
                continue;
            };
            let text = &source[name.byte_range()];
            if node.kind() == "function_definition" && !script && !text.starts_with('_') {
                continue;
            }
            result.helpers.insert(
                text,
                Helper {
                    name,
                    function,
                    arguments: Vec::new(),
                    escaped: false,
                },
            );
        }
        if result.helpers.is_empty() {
            return result;
        }

        // Every other occurrence must be a bare direct call. This deliberately
        // rejects aliases, overloads, duplicate definitions and callback escapes.
        let mut cursor = root.walk();
        'visit: loop {
            let node = cursor.node();
            if matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
                    | "jsx_identifier"
            ) {
                let text = &source[node.byte_range()];
                if matches!(text, "eval" | "exec" | "globals" | "locals" | "arguments") {
                    result.helpers.clear();
                    break;
                }
                if let Some(helper) = result.helpers.get_mut(text) {
                    if node != helper.name && !helper.escaped {
                        let args = node
                            .parent()
                            .filter(|call| {
                                matches!(call.kind(), "call" | "call_expression")
                                    && call.child_by_field_name("function") == Some(node)
                            })
                            .and_then(|call| call.child_by_field_name("arguments"));
                        if let Some(args) =
                            args.filter(|a| matches!(a.kind(), "arguments" | "argument_list"))
                        {
                            helper.arguments.push(args);
                        } else {
                            helper.escaped = true;
                        }
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    break 'visit;
                }
            }
        }
        result
            .helpers
            .retain(|_, h| !h.escaped && !h.arguments.is_empty());
        result
    }

    fn helper(&self, callee: Node<'_>) -> Option<&Helper<'tree>> {
        self.helpers.get(&self.source[callee.byte_range()])
    }

    pub(super) fn definition(&self, callee: Node<'_>) -> Option<Node<'tree>> {
        Some(self.helper(callee)?.function)
    }

    // A bounded, demand-driven backward walk. Cycles, fanout beyond the
    // budget and missing arguments all fail closed; no vacuous proofs.
    pub(super) fn fixed(
        &self,
        node: Node<'tree>,
        local: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    ) -> bool {
        if self.helpers.is_empty() {
            return false;
        }
        let mut proof = Proof {
            calls: self,
            local,
            remaining: 128,
            crossed: false,
        };
        proof.value(node, 0) && proof.crossed
    }
}

struct Proof<'a, 'tree, 'src, F> {
    calls: &'a LocalCalls<'tree, 'src>,
    local: F,
    remaining: usize,
    crossed: bool,
}

impl<'tree, F: Fn(Node<'tree>) -> Option<Node<'tree>>> Proof<'_, 'tree, '_, F> {
    fn value(&mut self, node: Node<'tree>, depth: usize) -> bool {
        if self.remaining == 0 || depth >= 16 {
            return false;
        }
        self.remaining -= 1;
        let src = self.calls.source;
        let mut fixed = |v| self.value(v, depth + 1);
        match node.kind() {
            "string_literal" | "raw_string_literal" => true,
            "string" | "template_string" | "concatenated_string" => {
                let mut cursor = node.walk();
                let safe = node.named_children(&mut cursor).all(|n| match n.kind() {
                    "interpolation" | "template_substitution" => {
                        n.named_child_count() == 1 && n.named_child(0).is_some_and(&mut fixed)
                    }
                    "string" => fixed(n),
                    "string_start" | "string_content" | "string_fragment" | "string_end"
                    | "escape_sequence" => true,
                    _ => false,
                });
                safe
            }
            "reference_expression" => node.child_by_field_name("value").is_some_and(fixed),
            "parenthesized_expression" => {
                node.named_child_count() == 1 && node.named_child(0).is_some_and(fixed)
            }
            "binary_expression" | "binary_operator" => {
                node.child_by_field_name("operator").is_some_and(|op| {
                    &src[op.byte_range()] == "+"
                        || (node.kind() == "binary_operator" && &src[op.byte_range()] == "/")
                }) && node.child_by_field_name("left").is_some_and(&mut fixed)
                    && node.child_by_field_name("right").is_some_and(fixed)
            }
            "identifier" => {
                if let Some(value) = (self.local)(node) {
                    return self.value(value, depth + 1);
                }
                let Some((helper, index)) = self.calls.parameter(node) else {
                    return false;
                };
                self.crossed = true;
                helper.arguments.iter().all(|args| {
                    let mut cursor = args.walk();
                    let mut words = args.named_children(&mut cursor).filter(|n| !n.is_extra());
                    for i in 0..=index {
                        let Some(arg) = words.next() else {
                            return false;
                        };
                        if matches!(
                            arg.kind(),
                            "spread_element"
                                | "keyword_argument"
                                | "list_splat"
                                | "dictionary_splat"
                        ) {
                            return false;
                        }
                        if i == index {
                            return self.value(arg, depth + 1);
                        }
                    }
                    false
                })
            }
            "call" | "call_expression" => {
                let Some(callee) = node.child_by_field_name("function") else {
                    return false;
                };
                let Some(function) = self.calls.definition(callee) else {
                    return false;
                };
                let Some(mut body) = function.child_by_field_name("body") else {
                    return false;
                };
                if matches!(body.kind(), "block" | "statement_block") {
                    if body.named_child_count() != 1 {
                        return false;
                    }
                    let Some(statement) = body.named_child(0) else {
                        return false;
                    };
                    body = statement;
                    if body.kind() == "return_statement" {
                        let Some(expr) = body.named_child(0) else {
                            return false;
                        };
                        body = expr;
                    } else if function.kind() != "function_item" {
                        return false;
                    }
                }
                self.crossed = true;
                self.value(body, depth + 1)
            }
            _ => false,
        }
    }
}

impl<'tree> LocalCalls<'tree, '_> {
    fn parameter(&self, mut use_site: Node<'tree>) -> Option<(&Helper<'tree>, usize)> {
        let name = &self.source[use_site.byte_range()];
        let function = loop {
            use_site = use_site.parent()?;
            match use_site.kind() {
                "function_definition"
                | "function_declaration"
                | "function_item"
                | "arrow_function" => break use_site,
                "function_expression"
                | "generator_function"
                | "generator_function_declaration"
                | "closure_expression"
                | "lambda"
                | "method_definition"
                | "class_definition"
                | "catch_clause" => return None,
                "with_statement" if use_site.child_by_field_name("object").is_some() => {
                    return None
                }
                _ => {}
            }
        };
        let helper_name = function
            .child_by_field_name("name")
            .or_else(|| function.parent()?.child_by_field_name("name"))?;
        let helper = self.helper(helper_name)?;
        if helper.function != function {
            return None;
        }
        let parameters = function
            .child_by_field_name("parameters")
            .or_else(|| function.child_by_field_name("parameter"))?;
        let mut index = 0;
        if parameters.kind() == "identifier" {
            if &self.source[parameters.byte_range()] != name {
                return None;
            }
        } else {
            let mut cursor = parameters.walk();
            let mut found = false;
            for arg in parameters
                .named_children(&mut cursor)
                .filter(|n| !n.is_extra())
            {
                let id = match arg.kind() {
                    "identifier" => arg,
                    "required_parameter" | "parameter" => arg.child_by_field_name("pattern")?,
                    "typed_parameter" => arg.named_child(0)?,
                    "default_parameter" | "typed_default_parameter" => {
                        arg.child_by_field_name("name")?
                    }
                    _ => return None,
                };
                if id.kind() != "identifier" {
                    return None;
                }
                if &self.source[id.byte_range()] == name {
                    if found || self.source[arg.byte_range()].starts_with("mut ") {
                        return None;
                    }
                    found = true;
                } else if !found {
                    index += 1;
                }
            }
            if !found {
                return None;
            }
        }
        // A parameter proof must not survive a conditional assignment, a
        // shadowing pattern, or a write in a nested scope.
        let mut rebound = false;
        walk_tree(
            function.child_by_field_name("body")?,
            self.source,
            &mut |node, src| {
                let field = match node.kind() {
                    "assignment"
                    | "assignment_expression"
                    | "augmented_assignment"
                    | "augmented_assignment_expression"
                    | "compound_assignment_expr"
                    | "for_statement"
                    | "for_in_statement"
                    | "for_in_clause" => "left",
                    "let_declaration" | "let_condition" | "match_arm" | "for_expression" => {
                        "pattern"
                    }
                    "variable_declarator"
                    | "named_expression"
                    | "function_definition"
                    | "function_declaration" => "name",
                    "update_expression"
                    | "as_pattern_target"
                    | "case_pattern"
                    | "delete_statement"
                    | "import_statement"
                    | "import_from_statement"
                    | "except_clause"
                    | "nonlocal_statement"
                    | "global_statement" => "",
                    _ => return,
                };
                let target = node.child_by_field_name(field).unwrap_or(node);
                rebound |= src[target.byte_range()]
                    .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                    .any(|word| word == name);
            },
        );
        (!rebound).then_some((helper, index))
    }
}
