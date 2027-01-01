//! Strict C frontend. Reject an entire translation unit on the first gap;
//! never publish a graph in which an unsupported operation has disappeared.
mod expr;

use super::*;
use crate::engine::parser::parse_file;
use crate::Language;
use std::collections::HashMap;
use tree_sitter::Node;

type Result<T, E = Diagnostic> = std::result::Result<T, E>;

fn span(n: Node<'_>) -> Span {
    let start = n.start_position();
    Span {
        start_byte: n.start_byte(),
        end_byte: n.end_byte(),
        line: start.row + 1,
        column: start.column + 1,
    }
}

fn error(n: Node<'_>, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        span: span(n),
        message: message.into(),
    }
}

fn unsupported(n: Node<'_>) -> Diagnostic {
    error(n, format!("unsupported C construct: {}", n.kind()))
}

fn field<'t>(n: Node<'t>, key: &str) -> Result<Node<'t>> {
    n.child_by_field_name(key).ok_or_else(|| unsupported(n))
}

fn children(n: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = n.walk();
    let mut more = cursor.goto_first_child();
    std::iter::from_fn(move || {
        while more {
            let child = cursor.node();
            more = cursor.goto_next_sibling();
            if child.is_named() && child.kind() != "comment" {
                return Some(child);
            }
        }
        None
    })
}

fn only_child(n: Node<'_>) -> Result<Node<'_>> {
    let mut nodes = children(n);
    let first = nodes.next().ok_or_else(|| unsupported(n))?;
    if let Some(extra) = nodes.next() {
        return Err(unsupported(extra));
    }
    Ok(first)
}

fn check_tree(root: Node<'_>) -> Result<()> {
    let mut cursor = root.walk();
    loop {
        let n = cursor.node();
        if n.is_error() || n.is_missing() {
            return Err(error(n, "C syntax error"));
        }
        // Bound subsequent recursive statement/expression walks even on
        // deeply nested or error-recovered input.
        if cursor.depth() > 96 {
            return Err(error(n, "C nesting exceeds 96 levels"));
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Ok(());
            }
        }
    }
}

/// Lower a single, self-contained C translation unit. No preprocessing,
/// linking, optimization, undefined-behavior checks or execution is performed.
pub fn lower_c(source: &str) -> Result<Module<'_>> {
    let tree = parse_file(source, Language::C).ok_or_else(|| Diagnostic {
        span: Span {
            start_byte: 0,
            end_byte: 0,
            line: 1,
            column: 1,
        },
        message: "C parser unavailable".into(),
    })?;
    let root = tree.root_node();
    check_tree(root)?;
    if source.contains("\\\n") || source.contains("\\\r\n") || source.contains('\0') {
        return Err(error(root, "line splices and NUL bytes are unsupported"));
    }
    let mut functions = Vec::new();
    let mut names = HashMap::new();
    for node in children(root) {
        // The standard allocation API is intrinsic; never resolve or read
        // arbitrary includes, even when the input comes from a file.
        if node.kind() == "preproc_include"
            && &source[field(node, "path")?.byte_range()] == "<stdlib.h>"
        {
            continue;
        }
        if node.kind() != "function_definition" {
            return Err(unsupported(node));
        }
        let (return_type, decl) = declarator(node, source)?;
        if decl.kind() != "function_declarator" {
            return Err(unsupported(decl));
        }
        let id = field(decl, "declarator")?;
        if id.kind() != "identifier" || children(decl).count() != 2 {
            return Err(unsupported(decl));
        }
        let name = &source[id.byte_range()];
        if names.insert(name, FunctionId(functions.len())).is_some() {
            return Err(error(id, "duplicate function definition"));
        }
        let mut b = Builder {
            source,
            names: &names,
            previous: &functions,
            cleanup_budget: node.end_byte() - node.start_byte(),
            function: Function {
                name,
                span: span(node),
                return_type,
                parameter_count: 0,
                locals: Vec::new(),
                blocks: Vec::new(),
            },
            active: Vec::new(),
            scope: 0,
            blocks: Vec::new(),
        };
        let params = field(decl, "parameters")?;
        let mut parameters = children(params).peekable();
        while let Some(p) = parameters.next() {
            if p.kind() != "parameter_declaration" {
                return Err(unsupported(p));
            }
            if b.active.is_empty()
                && parameters.peek().is_none()
                && children(p).count() == 1
                && &source[field(p, "type")?.byte_range()] == "void"
            {
                break;
            }
            let (ty, name) = declarator(p, source)?;
            if ty == Type::Int && name.kind() == "array_declarator" {
                let (id, _) = array_parts(name, source)?;
                b.bind(id, Type::IntPtr)?;
            } else {
                b.bind(name, ty)?;
            }
        }
        b.function.parameter_count = b.active.len();
        let body = field(node, "body")?;
        let entry = b.open();
        if let Some(mut tail) = b.sequence(body, entry, None)? {
            if return_type != Type::Void {
                return Err(error(body, "non-void function can fall through"));
            }
            b.cleanup(&mut tail, 0, body)?;
            b.finish(tail, body, Edge::Return { value: None });
        }
        b.function.blocks = b
            .blocks
            .into_iter()
            .map(|block| block.expect("every open block consumed"))
            .collect();
        functions.push(b.function);
    }
    if functions.is_empty() {
        return Err(error(root, "expected at least one C function definition"));
    }
    Ok(Module {
        schema_version: SCHEMA_VERSION,
        functions,
    })
}

// A declaration has exactly one type and one declarator, plus the body for
// a definition. Reject qualifiers, attributes and extra declarators rather
// than dropping meaningful C syntax (especially volatile and restrict).
fn declarator<'t>(n: Node<'t>, src: &str) -> Result<(Type, Node<'t>)> {
    let base = field(n, "type")?;
    let mut decl = field(n, "declarator")?;
    let body = n.child_by_field_name("body");
    for part in children(n) {
        if part != base && part != decl && Some(part) != body {
            return Err(unsupported(part));
        }
    }
    let mut ty = match &src[base.byte_range()] {
        "int" => Type::Int,
        "void" => Type::Void,
        _ => return Err(unsupported(base)),
    };
    if decl.kind() == "init_declarator" {
        if children(decl).count() != 2 {
            return Err(unsupported(decl));
        }
        decl = field(decl, "declarator")?;
    }
    if decl.kind() == "pointer_declarator" {
        if ty != Type::Int {
            return Err(unsupported(decl));
        }
        ty = Type::IntPtr;
        decl = only_child(decl)?;
    }
    Ok((ty, decl))
}

fn array_parts<'t>(decl: Node<'t>, src: &str) -> Result<(Node<'t>, Option<u32>)> {
    let id = field(decl, "declarator")?;
    let size = decl.child_by_field_name("size");
    if id.kind() != "identifier"
        || children(decl).any(|c| c != id && Some(c) != size)
        || decl
            .children(&mut decl.walk())
            .any(|c| c.kind() == "static")
    {
        return Err(unsupported(decl));
    }
    let length = size
        .map(|n| {
            let text = &src[n.byte_range()];
            if n.kind() == "number_literal" && !text.starts_with('0') {
                if let Ok(len @ 1..=536870911) = text.parse::<u32>() {
                    return Ok(len);
                }
            }
            Err(error(n, "expected a positive fixed int array length"))
        })
        .transpose()?;
    Ok((id, length))
}

/// A block is reserved before its successors are known. Finishing consumes
/// the handle, so no instruction can be appended after a terminator.
struct Open {
    id: BlockId,
    instructions: Vec<Instruction>,
}

impl Open {
    fn emit(&mut self, n: Node<'_>, action: Action) {
        self.instructions.push(Instruction {
            span: span(n),
            action,
        });
    }
}

#[derive(Clone, Copy)]
struct Loop {
    head: BlockId,
    exit: BlockId,
    keep: usize,
}

struct Builder<'a, 's> {
    source: &'s str,
    names: &'a HashMap<&'s str, FunctionId>,
    previous: &'a [Function<'s>],
    function: Function<'s>,
    active: Vec<LocalId>,
    scope: usize,
    cleanup_budget: usize,
    blocks: Vec<Option<Block>>,
}

impl Builder<'_, '_> {
    fn open(&mut self) -> Open {
        let id = BlockId(self.blocks.len());
        self.blocks.push(None);
        Open {
            id,
            instructions: Vec::new(),
        }
    }

    fn finish(&mut self, block: Open, n: Node<'_>, edge: Edge) {
        self.blocks[block.id.0] = Some(Block {
            instructions: block.instructions,
            terminator: Terminator {
                span: span(n),
                edge,
            },
        });
    }

    fn lookup(&self, name: &str) -> Option<LocalId> {
        self.active
            .iter()
            .rev()
            .copied()
            .find(|id| self.function.locals[id.0].name == name)
    }

    fn bind(&mut self, id: Node<'_>, ty: Type) -> Result<LocalId> {
        if id.kind() != "identifier" || ty == Type::Void {
            return Err(unsupported(id));
        }
        if self.active.len() >= 1024 {
            return Err(error(id, "more than 1024 simultaneously active locals"));
        }
        let name = &self.source[id.byte_range()];
        if self.active[self.scope..]
            .iter()
            .any(|i| self.function.locals[i.0].name == name)
        {
            return Err(error(id, format!("duplicate local `{name}`")));
        }
        let local = LocalId(self.function.locals.len());
        self.function.locals.push(Local {
            name,
            ty,
            span: span(id),
        });
        self.active.push(local);
        Ok(local)
    }

    // Emit path-specific lifetime ends without popping the lexical environment
    // needed by a sibling branch. Each loop iteration gets fresh storage.
    fn cleanup(&mut self, block: &mut Open, keep: usize, n: Node<'_>) -> Result<()> {
        // Many early returns past many locals can otherwise expand quadratically.
        self.cleanup_budget = self
            .cleanup_budget
            .checked_sub(self.active.len() - keep)
            .ok_or_else(|| error(n, "lifetime exit expansion exceeds function size budget"))?;
        for &local in self.active[keep..].iter().rev() {
            block.emit(n, Action::Dead { local });
        }
        Ok(())
    }

    fn sequence(&mut self, body: Node<'_>, entry: Open, lp: Option<Loop>) -> Result<Option<Open>> {
        let mut tail = Some(entry);
        for stmt in children(body) {
            let open =
                tail.ok_or_else(|| error(stmt, "unreachable statement after control transfer"))?;
            tail = self.statement(stmt, open, lp)?;
        }
        Ok(tail)
    }

    fn statement(
        &mut self,
        n: Node<'_>,
        mut block: Open,
        lp: Option<Loop>,
    ) -> Result<Option<Open>> {
        match n.kind() {
            "compound_statement" => {
                let outer = self.scope;
                self.scope = self.active.len();
                let mut tail = self.sequence(n, block, lp)?;
                if let Some(ref mut end) = tail {
                    self.cleanup(end, self.scope, n)?;
                }
                self.active.truncate(self.scope);
                self.scope = outer;
                return Ok(tail);
            }
            "declaration" => {
                if n.parent()
                    .is_none_or(|parent| parent.kind() != "compound_statement")
                {
                    return Err(unsupported(n));
                }
                let (ty, name) = declarator(n, self.source)?;
                let rhs = field(n, "declarator")?.child_by_field_name("value");
                if ty == Type::Int && name.kind() == "array_declarator" {
                    let (id, length) = array_parts(name, self.source)?;
                    let count = rhs.map_or(0, |init| children(init).count() as u32);
                    let length = length.unwrap_or(count);
                    if length == 0
                        || count > length
                        || rhs.is_some_and(|init| init.kind() != "initializer_list")
                    {
                        return Err(error(name, "invalid int array length or initializer"));
                    }
                    let local = self.bind(id, Type::IntArray { length })?;
                    block.emit(id, Action::Live { local });
                    if let Some(init) = rhs {
                        let mut values = Vec::with_capacity(count as usize);
                        for item in children(init) {
                            values.push(self.operand(item, Type::Int, &mut block)?);
                        }
                        block.emit(init, Action::InitArray { local, values });
                    }
                    return Ok(Some(block));
                }
                let local = self.bind(name, ty)?;
                block.emit(name, Action::Live { local });
                if let Some(rhs) = rhs {
                    let value = self.rhs(rhs, ty, &mut block)?;
                    block.emit(
                        n,
                        Action::Store {
                            place: Place::Local(local),
                            value,
                        },
                    );
                }
            }
            "expression_statement" => {
                if let Some(expr) = children(n).next() {
                    self.effect(expr, &mut block)?;
                }
            }
            "return_statement" => {
                let ty = self.function.return_type;
                let value = match (children(n).next(), ty) {
                    (None, Type::Void) => None,
                    (None, _) | (Some(_), Type::Void) => {
                        return Err(error(n, "return value does not match function type"))
                    }
                    (Some(rhs), _) => Some(self.rhs(rhs, ty, &mut block)?),
                };
                self.cleanup(&mut block, 0, n)?;
                self.finish(block, n, Edge::Return { value });
                return Ok(None);
            }
            "if_statement" => {
                let yes = self.open();
                let no = self.open();
                self.condition(field(n, "condition")?, block, yes.id, no.id)?;
                let yes = self.statement(field(n, "consequence")?, yes, lp)?;
                let no = match n.child_by_field_name("alternative") {
                    Some(alt) => self.statement(only_child(alt)?, no, lp)?,
                    None => Some(no),
                };
                return Ok(match (yes, no) {
                    (Some(a), Some(b)) => {
                        let join = self.open();
                        self.finish(a, n, Edge::Jump { target: join.id });
                        self.finish(b, n, Edge::Jump { target: join.id });
                        Some(join)
                    }
                    (a, b) => a.or(b),
                });
            }
            "while_statement" => {
                let head = self.open();
                let body = self.open();
                let exit = self.open();
                let lp = Loop {
                    head: head.id,
                    exit: exit.id,
                    keep: self.active.len(),
                };
                self.finish(block, n, Edge::Jump { target: lp.head });
                self.condition(field(n, "condition")?, head, body.id, exit.id)?;
                if let Some(tail) = self.statement(field(n, "body")?, body, Some(lp))? {
                    self.finish(tail, n, Edge::Jump { target: lp.head });
                }
                return Ok(Some(exit));
            }
            "break_statement" | "continue_statement" => {
                let lp = lp.ok_or_else(|| error(n, "loop transfer outside a loop"))?;
                let target = if n.kind() == "break_statement" {
                    lp.exit
                } else {
                    lp.head
                };
                self.cleanup(&mut block, lp.keep, n)?;
                self.finish(block, n, Edge::Jump { target });
                return Ok(None);
            }
            _ => return Err(unsupported(n)),
        }
        Ok(Some(block))
    }
}
