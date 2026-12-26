"""
C-subset recursive-descent parser and type/struct layout engine for tools/minicc (MIT License).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from tools.minicc.lexer import Token


# ---------------------------------------------------------------------------
# Types

@dataclass(frozen=True)
class CType:
    kind: str  # void, int, ptr, struct, array, funcptr
    size: int
    align: int
    signed: bool = False
    base: CType | None = None        # for ptr / array
    name: str | None = None          # for struct
    array_len: int = 0               # for array
    ret_type: CType | None = None    # for funcptr


@dataclass
class StructDef:
    name: str
    fields: dict[str, tuple[int, CType]] = field(default_factory=dict)  # field -> (offset, type)
    size: int = 0
    align: int = 1


# ---------------------------------------------------------------------------
# AST nodes

@dataclass
class FuncDecl:
    name: str
    ret_type: CType
    params: list[tuple[str, CType]]
    locals: list[tuple[str, CType]]
    body: list | None  # None for prototype
    is_static: bool = False


@dataclass
class Block:
    stmts: list


@dataclass
class IfStmt:
    cond: object
    then_b: object
    else_b: object | None


@dataclass
class WhileStmt:
    cond: object
    body: object


@dataclass
class ForStmt:
    init: object | None
    cond: object | None
    step: object | None
    body: object


@dataclass
class BreakStmt:
    pass


@dataclass
class ContinueStmt:
    pass


@dataclass
class ReturnStmt:
    expr: object | None


@dataclass
class ExprStmt:
    expr: object


@dataclass
class NumExpr:
    val: int
    ctype: CType


@dataclass
class StrExpr:
    raw: str


@dataclass
class VarExpr:
    name: str


@dataclass
class UnaryExpr:
    op: str  # -, ~, !, &, *
    expr: object


@dataclass
class CastExpr:
    ctype: CType
    expr: object


@dataclass
class BinaryExpr:
    op: str
    lhs: object
    rhs: object


@dataclass
class AssignExpr:
    lhs: object
    rhs: object


@dataclass
class MemberExpr:
    base: object
    field: str
    arrow: bool


@dataclass
class IndexExpr:
    base: object
    index: object


@dataclass
class CallExpr:
    callee: object
    args: list


@dataclass
class Program:
    structs: dict[str, StructDef]
    funcs: list[FuncDecl]
    ptr_size: int


# ---------------------------------------------------------------------------
# Parser

class Parser:
    def __init__(self, tokens: list[Token], ptr_size: int = 8) -> None:
        self.toks = tokens
        self.i = 0
        self.ptr_size = ptr_size
        self.structs: dict[str, StructDef] = {}
        self.typedefs: dict[str, CType] = {
            "uint8_t": CType("int", 1, 1, signed=False),
            "int8_t": CType("int", 1, 1, signed=True),
            "uint16_t": CType("int", 2, 2, signed=False),
            "int16_t": CType("int", 2, 2, signed=True),
            "uint32_t": CType("int", 4, 4, signed=False),
            "int32_t": CType("int", 4, 4, signed=True),
            "uint64_t": CType("int", 8, 8, signed=False),
            "int64_t": CType("int", 8, 8, signed=True),
        }
        self.t_void = CType("void", 0, 1)
        self.t_u64 = self.typedefs["uint64_t"]
        self.t_char = CType("int", 1, 1, signed=True)

    def peek(self, off: int = 0) -> Token:
        j = self.i + off
        return self.toks[j] if j < len(self.toks) else self.toks[-1]

    def take(self) -> Token:
        t = self.toks[self.i]
        self.i += 1
        return t

    def expect(self, kind: str, val: str | None = None) -> Token:
        t = self.take()
        if t.kind != kind or (val is not None and t.val != val):
            raise SyntaxError(f"line {t.line}: expected {kind} {val!r}, got {t.kind} {t.val!r}")
        return t

    def match(self, kind: str, val: str) -> bool:
        t = self.peek()
        if t.kind == kind and t.val == val:
            self.i += 1
            return True
        return False

    def is_type_start(self) -> bool:
        t = self.peek()
        if t.kind == "KW" and t.val in (
            "void", "char", "short", "int", "long", "unsigned", "signed",
            "const", "static", "extern", "struct",
        ):
            return True
        if t.kind == "ID" and t.val in self.typedefs:
            return True
        return False

    def ptr_of(self, base: CType) -> CType:
        return CType("ptr", self.ptr_size, self.ptr_size, base=base)

    def parse_program(self) -> Program:
        funcs: list[FuncDecl] = []
        while self.peek().kind != "EOF":
            if self.peek().val == "typedef":
                self.parse_typedef()
                continue
            if self.peek().val == "struct" and self.peek(2).val == "{":
                self.parse_struct_def()
                self.expect("OP", ";")
                continue
            fn = self.parse_func()
            if fn.body is not None:
                funcs.append(fn)
        return Program(self.structs, funcs, self.ptr_size)

    def parse_struct_def(self) -> CType:
        self.expect("KW", "struct")
        name = self.expect("ID").val
        if self.match("OP", "{"):
            sd = StructDef(name)
            off = 0
            max_align = 1
            while not self.match("OP", "}"):
                ft = self.parse_base_type()
                ft, fname = self.parse_declarator(ft)
                self.expect("OP", ";")
                a = ft.align
                if off % a != 0:
                    off += a - (off % a)
                sd.fields[fname] = (off, ft)
                off += ft.size
                if a > max_align:
                    max_align = a
            if off % max_align != 0:
                off += max_align - (off % max_align)
            sd.size = off
            sd.align = max_align
            self.structs[name] = sd
        sd = self.structs.get(name)
        if sd is None:
            return CType("struct", 0, 1, name=name)
        return CType("struct", sd.size, sd.align, name=name)

    def parse_typedef(self) -> None:
        self.expect("KW", "typedef")
        base = self.parse_base_type()
        # Function pointer typedef: typedef ret (*name)(args...);
        if self.peek().val == "(" and self.peek(1).val == "*":
            self.expect("OP", "(")
            self.expect("OP", "*")
            name = self.expect("ID").val
            self.expect("OP", ")")
            # Skip parameter list
            self.expect("OP", "(")
            depth = 1
            while depth > 0:
                t = self.take()
                if t.val == "(":
                    depth += 1
                elif t.val == ")":
                    depth -= 1
            self.expect("OP", ";")
            self.typedefs[name] = CType("funcptr", self.ptr_size, self.ptr_size, ret_type=base)
            return
        ty, name = self.parse_declarator(base)
        self.expect("OP", ";")
        self.typedefs[name] = ty

    def parse_base_type(self) -> CType:
        while self.peek().val in ("const", "static", "extern"):
            self.take()
        t = self.peek()
        if t.val == "struct":
            return self.parse_struct_def()
        if t.kind == "ID" and t.val in self.typedefs:
            self.take()
            return self.typedefs[t.val]
        if t.val == "void":
            self.take()
            return self.t_void
        # Built-in integer combinations (char, short, int, long, long long, unsigned/signed)
        unsigned = False
        size = 4
        longs = 0
        seen = False
        while self.peek().kind == "KW" and self.peek().val in (
            "unsigned", "signed", "char", "short", "int", "long", "const"
        ):
            w = self.take().val
            seen = True
            if w == "unsigned":
                unsigned = True
            elif w == "char":
                size = 1
            elif w == "short":
                size = 2
            elif w == "long":
                longs += 1
        if not seen:
            raise SyntaxError(f"line {t.line}: expected type, got {t.val!r}")
        if longs >= 2:
            size = 8
        elif longs == 1:
            size = self.ptr_size
        return CType("int", size, size, signed=not unsigned)

    def parse_declarator(self, base: CType) -> tuple[CType, str]:
        ty = base
        while self.match("OP", "*"):
            while self.match("KW", "const"):
                pass
            ty = self.ptr_of(ty)
        name = self.expect("ID").val
        if self.match("OP", "["):
            n = int(self.expect("NUM").val.rstrip("uUlL"), 0)
            self.expect("OP", "]")
            ty = CType("array", ty.size * n, ty.align, base=ty, array_len=n)
        return ty, name

    def parse_func(self) -> FuncDecl:
        is_static = False
        while self.peek().val in ("static", "extern"):
            if self.take().val == "static":
                is_static = True
        ret_t = self.parse_base_type()
        while self.match("OP", "*"):
            ret_t = self.ptr_of(ret_t)
        name = self.expect("ID").val
        self.expect("OP", "(")
        params: list[tuple[str, CType]] = []
        if not (self.peek().val == "void" and self.peek(1).val == ")"):
            if self.peek().val != ")":
                while True:
                    pt = self.parse_base_type()
                    pt, pname = self.parse_declarator(pt)
                    params.append((pname, pt))
                    if not self.match("OP", ","):
                        break
        else:
            self.take()  # void
        self.expect("OP", ")")
        if self.match("OP", ";"):
            return FuncDecl(name, ret_t, params, [], None, is_static)
        self.expect("OP", "{")
        locals_list: list[tuple[str, CType]] = []
        stmts: list = []
        while not self.match("OP", "}"):
            if self.is_type_start():
                lt = self.parse_base_type()
                lt, lname = self.parse_declarator(lt)
                locals_list.append((lname, lt))
                if self.match("OP", "="):
                    init = self.parse_expr()
                    stmts.append(ExprStmt(AssignExpr(VarExpr(lname), init)))
                self.expect("OP", ";")
            else:
                stmts.append(self.parse_stmt())
        return FuncDecl(name, ret_t, params, locals_list, stmts, is_static)

    def parse_stmt(self):
        t = self.peek()
        if self.match("OP", "{"):
            body = []
            while not self.match("OP", "}"):
                body.append(self.parse_stmt())
            return Block(body)
        if self.match("KW", "if"):
            self.expect("OP", "(")
            cond = self.parse_expr()
            self.expect("OP", ")")
            then_b = self.parse_stmt()
            else_b = self.parse_stmt() if self.match("KW", "else") else None
            return IfStmt(cond, then_b, else_b)
        if self.match("KW", "while"):
            self.expect("OP", "(")
            cond = self.parse_expr()
            self.expect("OP", ")")
            body = self.parse_stmt()
            return WhileStmt(cond, body)
        if self.match("KW", "for"):
            self.expect("OP", "(")
            init = None if self.peek().val == ";" else self.parse_expr()
            self.expect("OP", ";")
            cond = None if self.peek().val == ";" else self.parse_expr()
            self.expect("OP", ";")
            step = None if self.peek().val == ")" else self.parse_expr()
            self.expect("OP", ")")
            body = self.parse_stmt()
            return ForStmt(init, cond, step, body)
        if self.match("KW", "break"):
            self.expect("OP", ";")
            return BreakStmt()
        if self.match("KW", "continue"):
            self.expect("OP", ";")
            return ContinueStmt()
        if self.match("KW", "return"):
            if self.match("OP", ";"):
                return ReturnStmt(None)
            e = self.parse_expr()
            self.expect("OP", ";")
            return ReturnStmt(e)
        e = self.parse_expr()
        self.expect("OP", ";")
        return ExprStmt(e)

    # Expression precedence hierarchy
    def parse_expr(self):
        return self.parse_assign()

    def parse_assign(self):
        lhs = self.parse_logor()
        if self.match("OP", "="):
            rhs = self.parse_assign()
            return AssignExpr(lhs, rhs)
        return lhs

    def parse_logor(self):
        e = self.parse_logand()
        while self.match("OP", "||"):
            e = BinaryExpr("||", e, self.parse_logand())
        return e

    def parse_logand(self):
        e = self.parse_bitor()
        while self.match("OP", "&&"):
            e = BinaryExpr("&&", e, self.parse_bitor())
        return e

    def parse_bitor(self):
        e = self.parse_bitxor()
        while self.match("OP", "|"):
            e = BinaryExpr("|", e, self.parse_bitxor())
        return e

    def parse_bitxor(self):
        e = self.parse_bitand()
        while self.match("OP", "^"):
            e = BinaryExpr("^", e, self.parse_bitand())
        return e

    def parse_bitand(self):
        e = self.parse_eq()
        while self.match("OP", "&"):
            e = BinaryExpr("&", e, self.parse_eq())
        return e

    def parse_eq(self):
        e = self.parse_rel()
        while self.peek().val in ("==", "!="):
            op = self.take().val
            e = BinaryExpr(op, e, self.parse_rel())
        return e

    def parse_rel(self):
        e = self.parse_shift()
        while self.peek().val in ("<", "<=", ">", ">="):
            op = self.take().val
            e = BinaryExpr(op, e, self.parse_shift())
        return e

    def parse_shift(self):
        e = self.parse_add()
        while self.peek().val in ("<<", ">>"):
            op = self.take().val
            e = BinaryExpr(op, e, self.parse_add())
        return e

    def parse_add(self):
        e = self.parse_mul()
        while self.peek().val in ("+", "-"):
            op = self.take().val
            e = BinaryExpr(op, e, self.parse_mul())
        return e

    def parse_mul(self):
        e = self.parse_unary()
        while self.peek().val in ("*", "/", "%"):
            op = self.take().val
            e = BinaryExpr(op, e, self.parse_unary())
        return e

    def parse_unary(self):
        t = self.peek()
        if t.val == "(" and self._is_cast_ahead():
            self.expect("OP", "(")
            ty = self.parse_base_type()
            while self.match("OP", "*"):
                ty = self.ptr_of(ty)
            self.expect("OP", ")")
            return CastExpr(ty, self.parse_unary())
        if t.val in ("-", "~", "!", "&", "*"):
            op = self.take().val
            return UnaryExpr(op, self.parse_unary())
        return self.parse_postfix()

    def _is_cast_ahead(self) -> bool:
        # Look inside '(' to see if a type starts there
        saved = self.i
        self.i += 1
        ok = self.is_type_start()
        self.i = saved
        return ok

    def parse_postfix(self):
        e = self.parse_primary()
        while True:
            if self.match("OP", "."):
                f = self.expect("ID").val
                e = MemberExpr(e, f, arrow=False)
            elif self.match("OP", "->"):
                f = self.expect("ID").val
                e = MemberExpr(e, f, arrow=True)
            elif self.match("OP", "["):
                idx = self.parse_expr()
                self.expect("OP", "]")
                e = IndexExpr(e, idx)
            elif self.match("OP", "("):
                args = []
                if self.peek().val != ")":
                    while True:
                        args.append(self.parse_expr())
                        if not self.match("OP", ","):
                            break
                self.expect("OP", ")")
                e = CallExpr(e, args)
            else:
                break
        return e

    def parse_primary(self):
        t = self.peek()
        if t.kind == "NUM":
            self.take()
            s = t.val.rstrip("uUlL")
            return NumExpr(int(s, 0), self.t_u64)
        if t.kind == "STR":
            self.take()
            return StrExpr(t.val)
        if t.kind == "ID":
            self.take()
            return VarExpr(t.val)
        if self.match("OP", "("):
            e = self.parse_expr()
            self.expect("OP", ")")
            return e
        raise SyntaxError(f"line {t.line}: unexpected token {t.kind} {t.val!r}")
