"""
Simple 3-address IR lowering for tools/minicc (MIT License).

Every local variable and temporary lives in a stack frame slot (or virtual
temp mapped to a stack slot by the backend), keeping every target backend
short, non-optimizing, and easy to audit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from tools.minicc import parser as P


@dataclass
class IRInsn:
    op: str
    dst: int | None = None
    a: object = None
    b: object = None
    extra: object = None


@dataclass
class IRFunc:
    name: str
    is_static: bool
    n_params: int
    param_offsets: list[int]
    param_sizes: list[int]
    frame_size: int
    n_temps: int
    insns: list[IRInsn] = field(default_factory=list)


@dataclass
class IRModule:
    funcs: list[IRFunc]
    strings: list[tuple[str, str]]  # (label, raw_quoted_string)
    ptr_size: int


class IRBuilder:
    def __init__(self, prog: P.Program) -> None:
        self.prog = prog
        self.ptr_size = prog.ptr_size
        self.strings: list[tuple[str, str]] = []
        self.str_map: dict[str, str] = {}
        self.func_rets: dict[str, P.CType] = {fn.name: fn.ret_type for fn in prog.funcs}
        self.label_id = 0

    def new_label(self, prefix: str = "L") -> str:
        self.label_id += 1
        return f".{prefix}{self.label_id}"

    def intern_string(self, raw: str) -> str:
        if raw not in self.str_map:
            lbl = f".Lstr{len(self.strings)}"
            self.str_map[raw] = lbl
            self.strings.append((lbl, raw))
        return self.str_map[raw]

    def build(self) -> IRModule:
        ir_funcs = [self.build_func(fn) for fn in self.prog.funcs]
        return IRModule(ir_funcs, self.strings, self.ptr_size)

    def build_func(self, fn: P.FuncDecl) -> IRFunc:
        self.cur_insns: list[IRInsn] = []
        self.temp_id = 0
        self.loop_stack: list[tuple[str, str]] = []  # (continue_lbl, break_lbl)

        # Layout locals & params in stack frame starting at offset 0
        self.var_info: dict[str, tuple[int, P.CType]] = {}
        off = 0

        def alloc_slot(name: str, ty: P.CType) -> int:
            nonlocal off
            a = max(ty.align, 8) if ty.kind in ("struct", "array") else ty.align
            if off % a != 0:
                off += a - (off % a)
            pos = off
            sz = max(ty.size, self.ptr_size) if ty.kind != "array" and ty.kind != "struct" else ty.size
            off += sz
            self.var_info[name] = (pos, ty)
            return pos

        param_offsets = []
        param_sizes = []
        for pname, pty in fn.params:
            p_off = alloc_slot(pname, pty)
            param_offsets.append(p_off)
            param_sizes.append(pty.size)

        for lname, lty in fn.locals:
            alloc_slot(lname, lty)

        if off % 16 != 0:
            off += 16 - (off % 16)

        assert fn.body is not None
        for stmt in fn.body:
            self.emit_stmt(stmt)
        if not self.cur_insns or self.cur_insns[-1].op != "ret":
            self.cur_insns.append(IRInsn("ret", a=None))

        return IRFunc(
            name=fn.name,
            is_static=fn.is_static,
            n_params=len(fn.params),
            param_offsets=param_offsets,
            param_sizes=param_sizes,
            frame_size=off,
            n_temps=self.temp_id,
            insns=self.cur_insns,
        )

    def new_temp(self) -> int:
        t = self.temp_id
        self.temp_id += 1
        return t

    def emit(self, op: str, dst=None, a=None, b=None, extra=None) -> None:
        self.cur_insns.append(IRInsn(op, dst, a, b, extra))

    def emit_stmt(self, s) -> None:
        if isinstance(s, P.Block):
            for st in s.stmts:
                self.emit_stmt(st)
        elif isinstance(s, P.ExprStmt):
            self.emit_rval(s.expr)
        elif isinstance(s, P.ReturnStmt):
            if s.expr is None:
                self.emit("ret", a=None)
            else:
                t, _ = self.emit_rval(s.expr)
                self.emit("ret", a=t)
        elif isinstance(s, P.IfStmt):
            cond, _ = self.emit_rval(s.cond)
            l_else = self.new_label("else")
            l_end = self.new_label("endif")
            self.emit("bz", a=cond, extra=l_else if s.else_b else l_end)
            self.emit_stmt(s.then_b)
            if s.else_b:
                self.emit("jmp", extra=l_end)
                self.emit("label", extra=l_else)
                self.emit_stmt(s.else_b)
            self.emit("label", extra=l_end)
        elif isinstance(s, P.WhileStmt):
            l_top = self.new_label("while")
            l_end = self.new_label("endw")
            self.loop_stack.append((l_top, l_end))
            self.emit("label", extra=l_top)
            cond, _ = self.emit_rval(s.cond)
            self.emit("bz", a=cond, extra=l_end)
            self.emit_stmt(s.body)
            self.emit("jmp", extra=l_top)
            self.emit("label", extra=l_end)
            self.loop_stack.pop()
        elif isinstance(s, P.ForStmt):
            if s.init is not None:
                self.emit_rval(s.init)
            l_top = self.new_label("for")
            l_step = self.new_label("forstep")
            l_end = self.new_label("endfor")
            self.loop_stack.append((l_step, l_end))
            self.emit("label", extra=l_top)
            if s.cond is not None:
                cond, _ = self.emit_rval(s.cond)
                self.emit("bz", a=cond, extra=l_end)
            self.emit_stmt(s.body)
            self.emit("label", extra=l_step)
            if s.step is not None:
                self.emit_rval(s.step)
            self.emit("jmp", extra=l_top)
            self.emit("label", extra=l_end)
            self.loop_stack.pop()
        elif isinstance(s, P.BreakStmt):
            self.emit("jmp", extra=self.loop_stack[-1][1])
        elif isinstance(s, P.ContinueStmt):
            self.emit("jmp", extra=self.loop_stack[-1][0])
        else:
            raise ValueError(f"unsupported statement: {s}")

    def emit_lval(self, e) -> tuple[int, P.CType]:
        """Return (temp holding address of lvalue, lvalue CType)."""
        if isinstance(e, P.VarExpr):
            off, ty = self.var_info[e.name]
            t = self.new_temp()
            self.emit("local_addr", dst=t, a=off)
            return t, ty
        if isinstance(e, P.UnaryExpr) and e.op == "*":
            addr, ptr_ty = self.emit_rval(e.expr)
            assert ptr_ty.base is not None
            return addr, ptr_ty.base
        if isinstance(e, P.MemberExpr):
            if e.arrow:
                base_addr, ptr_ty = self.emit_rval(e.base)
                assert ptr_ty.base is not None and ptr_ty.base.name is not None
                sd = self.prog.structs[ptr_ty.base.name]
            else:
                base_addr, st_ty = self.emit_lval(e.base)
                assert st_ty.name is not None
                sd = self.prog.structs[st_ty.name]
            foff, fty = sd.fields[e.field]
            if foff == 0:
                return base_addr, fty
            c = self.new_temp()
            self.emit("const", dst=c, a=foff)
            t = self.new_temp()
            self.emit("add", dst=t, a=base_addr, b=c)
            return t, fty
        if isinstance(e, P.IndexExpr):
            if isinstance(e.base, P.VarExpr) and self.var_info[e.base.name][1].kind == "array":
                base_addr, arr_ty = self.emit_lval(e.base)
                elem_ty = arr_ty.base
            else:
                base_addr, ptr_ty = self.emit_rval(e.base)
                elem_ty = ptr_ty.base
            assert elem_ty is not None
            idx, _ = self.emit_rval(e.index)
            if elem_ty.size == 1:
                off_t = idx
            else:
                sz_t = self.new_temp()
                self.emit("const", dst=sz_t, a=elem_ty.size)
                off_t = self.new_temp()
                self.emit("mul", dst=off_t, a=idx, b=sz_t)
            addr = self.new_temp()
            self.emit("add", dst=addr, a=base_addr, b=off_t)
            return addr, elem_ty
        raise ValueError(f"cannot take address of {e}")

    def emit_rval(self, e) -> tuple[int, P.CType]:
        u64 = P.CType("int", 8, 8, signed=False)
        if isinstance(e, P.NumExpr):
            t = self.new_temp()
            self.emit("const", dst=t, a=e.val)
            return t, e.ctype
        if isinstance(e, P.StrExpr):
            lbl = self.intern_string(e.raw)
            t = self.new_temp()
            self.emit("sym_addr", dst=t, extra=lbl)
            return t, P.CType("ptr", self.ptr_size, self.ptr_size, base=P.CType("int", 1, 1))
        if isinstance(e, P.VarExpr):
            off, ty = self.var_info[e.name]
            if ty.kind == "array":
                t = self.new_temp()
                self.emit("local_addr", dst=t, a=off)
                return t, P.CType("ptr", self.ptr_size, self.ptr_size, base=ty.base)
            addr = self.new_temp()
            self.emit("local_addr", dst=addr, a=off)
            t = self.new_temp()
            self.emit("load", dst=t, a=addr, extra=(ty.size, ty.signed))
            return t, ty
        if isinstance(e, P.AssignExpr):
            addr, lty = self.emit_lval(e.lhs)
            val, _ = self.emit_rval(e.rhs)
            self.emit("store", a=addr, b=val, extra=lty.size)
            return val, lty
        if isinstance(e, P.CastExpr):
            val, _ = self.emit_rval(e.expr)
            if e.ctype.kind == "int" and e.ctype.size < 8:
                t = self.new_temp()
                self.emit("trunc", dst=t, a=val, extra=(e.ctype.size, e.ctype.signed))
                return t, e.ctype
            return val, e.ctype
        if isinstance(e, P.UnaryExpr):
            if e.op == "&":
                addr, ty = self.emit_lval(e.expr)
                return addr, P.CType("ptr", self.ptr_size, self.ptr_size, base=ty)
            if e.op == "*":
                addr, pty = self.emit_rval(e.expr)
                assert pty.base is not None
                t = self.new_temp()
                self.emit("load", dst=t, a=addr, extra=(pty.base.size, pty.base.signed))
                return t, pty.base
            v, ty = self.emit_rval(e.expr)
            t = self.new_temp()
            if e.op == "~":
                self.emit("bitnot", dst=t, a=v)
            elif e.op == "-":
                self.emit("neg", dst=t, a=v)
            elif e.op == "!":
                z = self.new_temp()
                self.emit("const", dst=z, a=0)
                self.emit("eq", dst=t, a=v, b=z)
            else:
                raise ValueError(f"unknown unary {e.op}")
            return t, u64
        if isinstance(e, P.MemberExpr) or isinstance(e, P.IndexExpr):
            addr, ty = self.emit_lval(e)
            if ty.kind == "array":
                return addr, P.CType("ptr", self.ptr_size, self.ptr_size, base=ty.base)
            t = self.new_temp()
            self.emit("load", dst=t, a=addr, extra=(ty.size, ty.signed))
            return t, ty
        if isinstance(e, P.BinaryExpr):
            if e.op == "&&":
                res = self.new_temp()
                l_false = self.new_label("and_f")
                l_end = self.new_label("and_e")
                a, _ = self.emit_rval(e.lhs)
                self.emit("bz", a=a, extra=l_false)
                b, _ = self.emit_rval(e.rhs)
                self.emit("bz", a=b, extra=l_false)
                self.emit("const", dst=res, a=1)
                self.emit("jmp", extra=l_end)
                self.emit("label", extra=l_false)
                self.emit("const", dst=res, a=0)
                self.emit("label", extra=l_end)
                return res, u64
            if e.op == "||":
                res = self.new_temp()
                l_true = self.new_label("or_t")
                l_end = self.new_label("or_e")
                a, _ = self.emit_rval(e.lhs)
                self.emit("bnz", a=a, extra=l_true)
                b, _ = self.emit_rval(e.rhs)
                self.emit("bnz", a=b, extra=l_true)
                self.emit("const", dst=res, a=0)
                self.emit("jmp", extra=l_end)
                self.emit("label", extra=l_true)
                self.emit("const", dst=res, a=1)
                self.emit("label", extra=l_end)
                return res, u64
            a, aty = self.emit_rval(e.lhs)
            b, bty = self.emit_rval(e.rhs)
            t = self.new_temp()
            op_map = {
                "+": "add", "-": "sub", "*": "mul",
                "&": "and", "|": "or", "^": "xor",
                "<<": "shl", ">>": "shr",
                "==": "eq", "!=": "ne",
                "<": "ult", "<=": "ule", ">": "ugt", ">=": "uge",
            }
            ir_op = op_map[e.op]
            if ir_op in ("ult", "ule", "ugt", "uge") and (aty.signed or bty.signed):
                ir_op = "s" + ir_op[1:]
            self.emit(ir_op, dst=t, a=a, b=b)
            return t, u64
        if isinstance(e, P.CallExpr):
            arg_vals = [self.emit_rval(arg) for arg in e.args]
            arg_temps = [t for t, _ in arg_vals]
            arg_sizes = [ty.size for _, ty in arg_vals]
            res = self.new_temp()
            if isinstance(e.callee, P.VarExpr) and e.callee.name not in self.var_info:
                ret_ty = self.func_rets.get(e.callee.name, u64)
                self.emit("call_direct", dst=res, a=arg_temps, b=arg_sizes, extra=(e.callee.name, ret_ty.size))
                return res, ret_ty
            fn_ptr, fn_ty = self.emit_rval(e.callee)
            ret_ty = fn_ty.ret_type if (fn_ty.kind == "funcptr" and fn_ty.ret_type) else u64
            self.emit("call_indirect", dst=res, a=fn_ptr, b=arg_temps, extra=(arg_sizes, ret_ty.size))
            return res, ret_ty
        raise ValueError(f"unsupported expression: {e}")
