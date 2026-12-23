use super::*;

#[derive(Clone, Copy)]
struct Value {
    id: ValueId,
    ty: Type,
}

impl Open {
    fn eval(&mut self, n: Node<'_>, ty: Type, expr: Expr) -> Value {
        let id = ValueId(self.instructions.len());
        self.emit(n, Action::Eval { ty, expr });
        Value { id, ty }
    }
}

fn unparen(mut n: Node<'_>) -> Result<Node<'_>> {
    while n.kind() == "parenthesized_expression" {
        n = only_child(n)?;
    }
    Ok(n)
}

fn require(n: Node<'_>, actual: Type, expected: Type) -> Result<()> {
    if actual != expected {
        return Err(error(n, format!("expected {expected:?}, found {actual:?}")));
    }
    Ok(())
}

impl Builder<'_, '_> {
    fn place(&self, n: Node<'_>, block: &mut Open) -> Result<(Place, Type)> {
        let n = unparen(n)?;
        match n.kind() {
            "identifier" => {
                let name = &self.source[n.byte_range()];
                let local = self
                    .lookup(name)
                    .ok_or_else(|| error(n, format!("unbound local `{name}`")))?;
                let ty = self.function.locals[local.0].ty;
                if matches!(ty, Type::IntArray { .. }) {
                    return Err(error(n, "array is not assignable"));
                }
                Ok((Place::Local(local), ty))
            }
            "subscript_expression" => {
                let base = self.operand(field(n, "argument")?, Type::IntPtr, block)?;
                let index = self.operand(field(n, "index")?, Type::Int, block)?;
                let address = block.eval(
                    n,
                    Type::IntPtr,
                    Expr::Offset {
                        base,
                        index,
                        subtract: false,
                    },
                );
                Ok((Place::Indirect(address.id), Type::Int))
            }
            "pointer_expression" if field(n, "operator")?.kind() == "*" => {
                let arg = field(n, "argument")?;
                let ptr = self.pure(arg, block)?;
                require(arg, ptr.ty, Type::IntPtr)?;
                Ok((Place::Indirect(ptr.id), Type::Int))
            }
            _ => Err(unsupported(n)),
        }
    }

    /// Expressions used as operands cannot contain calls, assignments or
    /// updates. This avoids inventing a sequencing rule for C side effects.
    fn pure(&self, n: Node<'_>, block: &mut Open) -> Result<Value> {
        let n = unparen(n)?;
        let expr = match n.kind() {
            "sizeof_expression" => Expr::Int {
                value: self.sizeof(n)?,
            },
            "number_literal" => {
                let text = &self.source[n.byte_range()];
                let digits = text.trim_start_matches(['+', '-']);
                if digits.starts_with('0') && digits.len() > 1 {
                    return Err(error(
                        n,
                        "expected a decimal integer without a leading zero",
                    ));
                }
                let value = text
                    .parse()
                    .map_err(|_| error(n, "expected a signed 32-bit decimal integer"))?;
                Expr::Int { value }
            }
            "pointer_expression" if field(n, "operator")?.kind() == "&" => {
                let (place, ty) = self.place(field(n, "argument")?, block)?;
                require(n, ty, Type::Int)?;
                return Ok(match place {
                    Place::Local(local) => block.eval(n, Type::IntPtr, Expr::Address { local }),
                    Place::Indirect(id) => Value {
                        id,
                        ty: Type::IntPtr,
                    },
                });
            }
            "identifier" | "pointer_expression" | "subscript_expression" => {
                if n.kind() == "identifier" {
                    if let Some(local) = self.lookup(&self.source[n.byte_range()]) {
                        if matches!(self.function.locals[local.0].ty, Type::IntArray { .. }) {
                            return Ok(block.eval(n, Type::IntPtr, Expr::Address { local }));
                        }
                    }
                }
                let (place, ty) = self.place(n, block)?;
                return Ok(block.eval(n, ty, Expr::Read { place }));
            }
            "unary_expression" => {
                let operand = self.pure(field(n, "argument")?, block)?;
                let op = match field(n, "operator")?.kind() {
                    "!" => Unary::Not,
                    "-" => Unary::Neg,
                    "~" => Unary::BitNot,
                    _ => return Err(unsupported(n)),
                };
                if op != Unary::Not {
                    require(n, operand.ty, Type::Int)?;
                }
                Expr::Unary {
                    op,
                    operand: operand.id,
                }
            }
            "binary_expression" => {
                let operator = field(n, "operator")?;
                let op = match operator.kind() {
                    "+" => Binary::Add,
                    "-" => Binary::Sub,
                    "*" => Binary::Mul,
                    "/" => Binary::Div,
                    "%" => Binary::Rem,
                    "==" => Binary::Eq,
                    "!=" => Binary::Ne,
                    "<" => Binary::Lt,
                    "<=" => Binary::Le,
                    ">" => Binary::Gt,
                    ">=" => Binary::Ge,
                    "&" => Binary::BitAnd,
                    "|" => Binary::BitOr,
                    "^" => Binary::BitXor,
                    _ => return Err(unsupported(operator)),
                };
                let left = unparen(field(n, "left")?)?;
                let right = unparen(field(n, "right")?)?;
                let equality = matches!(op, Binary::Eq | Binary::Ne);
                let (left, right) = if equality
                    && matches!(&self.source[left.byte_range()], "0" | "NULL")
                {
                    let r = self.pure(right, block)?;
                    (self.operand(left, r.ty, block)?, r.id)
                } else {
                    let l = self.pure(left, block)?;
                    if matches!(op, Binary::Add | Binary::Sub) {
                        let r = self.pure(right, block)?;
                        return self.additive(n, l, r, op, block);
                    }
                    if !equality && !matches!(op, Binary::Lt | Binary::Le | Binary::Gt | Binary::Ge)
                    {
                        require(left, l.ty, Type::Int)?;
                    }
                    (l.id, self.operand(right, l.ty, block)?)
                };
                Expr::Binary { op, left, right }
            }
            _ => return Err(unsupported(n)),
        };
        Ok(block.eval(n, Type::Int, expr))
    }

    fn additive(
        &self,
        n: Node<'_>,
        l: Value,
        r: Value,
        op: Binary,
        block: &mut Open,
    ) -> Result<Value> {
        let subtract = op == Binary::Sub;
        let (left, right) = (l.id, r.id);
        let (base, index) = match (l.ty, r.ty) {
            (Type::IntPtr, Type::Int) => (left, right),
            (Type::Int, Type::IntPtr) if !subtract => (right, left),
            (Type::IntPtr, Type::IntPtr) if subtract => {
                return Ok(block.eval(n, Type::Int, Expr::Distance { left, right }))
            }
            (Type::Int, Type::Int) => {
                return Ok(block.eval(n, Type::Int, Expr::Binary { op, left, right }))
            }
            _ => return Err(error(n, "invalid pointer arithmetic")),
        };
        Ok(block.eval(
            n,
            Type::IntPtr,
            Expr::Offset {
                base,
                index,
                subtract,
            },
        ))
    }

    pub(super) fn operand(&self, n: Node<'_>, ty: Type, block: &mut Open) -> Result<ValueId> {
        let n = unparen(n)?;
        if ty == Type::IntPtr && matches!(&self.source[n.byte_range()], "0" | "NULL") {
            return Ok(block.eval(n, ty, Expr::Null).id);
        }
        let value = self.pure(n, block)?;
        require(n, value.ty, ty)?;
        Ok(value.id)
    }

    // sizeof does not evaluate its operand. In particular, sizeof *p in
    // p's own initializer must not emit an uninitialized pointer read.
    fn sizeof(&self, n: Node<'_>) -> Result<i32> {
        if let Some(ty) = n.child_by_field_name("type") {
            if &self.source[ty.byte_range()] == "int" {
                return Ok(4);
            }
        } else {
            let value = unparen(field(n, "value")?)?;
            let (id, ty) = if value.kind() == "pointer_expression"
                && field(value, "operator")?.kind() == "*"
            {
                (unparen(field(value, "argument")?)?, Type::IntPtr)
            } else {
                (value, Type::Int)
            };
            if id.kind() == "identifier" {
                if let Some(local) = self.lookup(&self.source[id.byte_range()]) {
                    let actual = self.function.locals[local.0].ty;
                    if ty == actual {
                        return Ok(4);
                    }
                    if let Type::IntArray { length } = actual {
                        return Ok(if ty == Type::Int {
                            (length * 4) as i32
                        } else {
                            4
                        });
                    }
                }
            }
        }
        Err(error(n, "expected sizeof an int or int array"))
    }

    fn heap_call(&self, name: &str, n: Node<'_>, block: &mut Open) -> Result<Value> {
        let list = field(n, "arguments")?;
        let mut args = children(list);
        let wrong_arity = || error(list, format!("wrong number of arguments to {name}"));
        let first = args.next().ok_or_else(wrong_arity)?;
        let second = if matches!(name, "calloc" | "realloc") {
            Some(args.next().ok_or_else(wrong_arity)?)
        } else {
            None
        };
        if args.next().is_some() {
            return Err(wrong_arity());
        }
        if name == "free" {
            let pointer = self.operand(first, Type::IntPtr, block)?;
            return Ok(block.eval(n, Type::Void, Expr::Free { pointer }));
        }
        let size = |arg, block: &mut Open| -> Result<ValueId> {
            let id = self.operand(arg, Type::Int, block)?;
            if matches!(block.instructions[id.0].action, Action::Eval { expr: Expr::Int { value }, .. } if value < 4)
            {
                return Err(error(arg, "allocation must hold at least one int"));
            }
            Ok(id)
        };
        if name == "realloc" {
            let pointer = self.operand(first, Type::IntPtr, block)?;
            let bytes = size(second.unwrap(), block)?;
            return Ok(block.eval(n, Type::IntPtr, Expr::Reallocate { pointer, bytes }));
        }
        let bytes = if let Some(second) = second {
            let left = self.operand(first, Type::Int, block)?;
            let right = self.operand(second, Type::Int, block)?;
            block
                .eval(
                    list,
                    Type::Int,
                    Expr::Binary {
                        op: Binary::Mul,
                        left,
                        right,
                    },
                )
                .id
        } else {
            size(first, block)?
        };
        Ok(block.eval(
            n,
            Type::IntPtr,
            Expr::Allocate {
                bytes,
                zeroed: name == "calloc",
            },
        ))
    }

    fn call(&self, n: Node<'_>, block: &mut Open) -> Result<Value> {
        let callee = field(n, "function")?;
        let name = &self.source[callee.byte_range()];
        if callee.kind() != "identifier" || self.lookup(name).is_some() {
            return Err(unsupported(callee));
        }
        if matches!(name, "malloc" | "calloc" | "free" | "realloc")
            && !self.names.contains_key(name)
        {
            return self.heap_call(name, n, block);
        }
        let &function = self
            .names
            .get(name)
            .ok_or_else(|| error(callee, format!("no visible definition for `{name}`")))?;
        // Definitions enter the symbol table in source order, including the
        // current function so recursive calls have a complete signature.
        let target = self.previous.get(function.0).unwrap_or(&self.function);
        let arguments = field(n, "arguments")?;
        let mut actual = children(arguments);
        let mut args = Vec::with_capacity(target.parameter_count);
        for param in &target.locals[..target.parameter_count] {
            let arg = actual
                .next()
                .ok_or_else(|| error(arguments, "too few arguments"))?;
            args.push(self.operand(arg, param.ty, block)?);
        }
        if let Some(extra) = actual.next() {
            return Err(error(extra, "too many arguments"));
        }
        Ok(block.eval(n, target.return_type, Expr::Call { function, args }))
    }

    pub(super) fn rhs(&self, n: Node<'_>, ty: Type, block: &mut Open) -> Result<ValueId> {
        let n = unparen(n)?;
        if n.kind() != "call_expression" {
            return self.operand(n, ty, block);
        }
        let value = self.call(n, block)?;
        require(n, value.ty, ty)?;
        Ok(value.id)
    }

    pub(super) fn effect(&self, n: Node<'_>, block: &mut Open) -> Result<()> {
        let n = unparen(n)?;
        match n.kind() {
            "assignment_expression" if field(n, "operator")?.kind() == "=" => {
                let (place, ty) = self.place(field(n, "left")?, block)?;
                let rhs = field(n, "right")?;
                // A call might change the pointer used by an indirect store.
                let value = match place {
                    Place::Local(_) => self.rhs(rhs, ty, block)?,
                    Place::Indirect(_) => self.operand(rhs, ty, block)?,
                };
                block.emit(n, Action::Store { place, value });
            }
            "assignment_expression" if matches!(field(n, "operator")?.kind(), "+=" | "-=") => {
                let lhs = field(n, "left")?;
                let (place, ty) = self.place(lhs, block)?;
                let left = block.eval(lhs, ty, Expr::Read { place });
                let right = self.pure(field(n, "right")?, block)?;
                require(n, right.ty, Type::Int)?;
                let op = if field(n, "operator")?.kind() == "+=" {
                    Binary::Add
                } else {
                    Binary::Sub
                };
                let value = self.additive(n, left, right, op, block)?.id;
                block.emit(n, Action::Store { place, value });
            }
            "update_expression" => {
                let arg = field(n, "argument")?;
                let (place, ty) = self.place(arg, block)?;
                let op = match field(n, "operator")?.kind() {
                    "++" => Binary::Add,
                    "--" => Binary::Sub,
                    _ => return Err(unsupported(n)),
                };
                let left = block.eval(arg, ty, Expr::Read { place });
                let right = block.eval(n, Type::Int, Expr::Int { value: 1 });
                let value = self.additive(n, left, right, op, block)?.id;
                block.emit(n, Action::Store { place, value });
            }
            "call_expression" => {
                self.call(n, block)?;
            }
            _ => return Err(unsupported(n)),
        }
        Ok(())
    }

    /// Short-circuit evaluation is control flow, not an eager binary operator.
    pub(super) fn condition(
        &mut self,
        n: Node<'_>,
        mut block: Open,
        yes: BlockId,
        no: BlockId,
    ) -> Result<()> {
        let n = unparen(n)?;
        if n.kind() == "unary_expression" && field(n, "operator")?.kind() == "!" {
            return self.condition(field(n, "argument")?, block, no, yes);
        }
        if n.kind() == "binary_expression" {
            let op = field(n, "operator")?.kind();
            if matches!(op, "&&" | "||") {
                let next = self.open();
                let (y, z) = if op == "&&" {
                    (next.id, no)
                } else {
                    (yes, next.id)
                };
                self.condition(field(n, "left")?, block, y, z)?;
                return self.condition(field(n, "right")?, next, yes, no);
            }
        }
        let condition = self.pure(n, &mut block)?.id;
        self.finish(block, n, Edge::Branch { condition, yes, no });
        Ok(())
    }
}
