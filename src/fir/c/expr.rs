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
                Ok((Place::Local(local), self.function.locals[local.0].ty))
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
                let Place::Local(local) = place else {
                    return Err(unsupported(n));
                };
                require(n, ty, Type::Int)?;
                return Ok(block.eval(n, Type::IntPtr, Expr::Address { local }));
            }
            "identifier" | "pointer_expression" => {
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
                let (left, right) = if equality && &self.source[left.byte_range()] == "0" {
                    let r = self.pure(right, block)?;
                    (self.operand(left, r.ty, block)?, r.id)
                } else {
                    let l = self.pure(left, block)?;
                    if !equality {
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

    fn operand(&self, n: Node<'_>, ty: Type, block: &mut Open) -> Result<ValueId> {
        let n = unparen(n)?;
        if ty == Type::IntPtr && &self.source[n.byte_range()] == "0" {
            return Ok(block.eval(n, ty, Expr::Null).id);
        }
        let value = self.pure(n, block)?;
        require(n, value.ty, ty)?;
        Ok(value.id)
    }

    fn call(&self, n: Node<'_>, block: &mut Open) -> Result<Value> {
        let callee = field(n, "function")?;
        let name = &self.source[callee.byte_range()];
        if callee.kind() != "identifier" || self.lookup(name).is_some() {
            return Err(unsupported(callee));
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
            "update_expression" => {
                let arg = field(n, "argument")?;
                let (place, ty) = self.place(arg, block)?;
                require(arg, ty, Type::Int)?;
                let op = match field(n, "operator")?.kind() {
                    "++" => Binary::Add,
                    "--" => Binary::Sub,
                    _ => return Err(unsupported(n)),
                };
                let left = block.eval(arg, ty, Expr::Read { place }).id;
                let right = block.eval(n, ty, Expr::Int { value: 1 }).id;
                let value = block.eval(n, ty, Expr::Binary { op, left, right }).id;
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
