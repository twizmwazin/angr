# pylint:disable=unused-argument,no-self-use
from __future__ import annotations

from abc import abstractmethod
from collections import OrderedDict
from collections.abc import Callable
from types import GeneratorType
from typing import Any, ClassVar, cast

from angr.rustylib.ailment import Expression as _RustExpression  # pylint:disable=import-error
from angr.rustylib.ailment import Statement as _RustStatement  # pylint:disable=import-error

from . import Block
from .expression import (
    ITE,
    Array,
    Atom,
    BasePointerOffset,
    BinaryOp,
    Call,
    ComboRegister,
    Const,
    Convert,
    DirtyExpression,
    Expression,
    Extract,
    FunctionLikeMacro,
    Insert,
    IRegister,
    Let,
    Load,
    Macro,
    MultiStatementExpression,
    Phi,
    Register,
    Reinterpret,
    RustEnum,
    StackBaseOffset,
    StringLiteral,
    Struct,
    Tmp,
    UnaryOp,
    VEXCCallExpression,
    VirtualVariable,
)
from .statement import (
    CAS,
    Assignment,
    ConditionalJump,
    DirtyStatement,
    IncompleteSwitchCaseHeadStatement,
    Jump,
    Label,
    NoOp,
    Return,
    SideEffectStatement,
    Statement,
    Store,
    WeakAssignment,
)

_DEFAULT_STMT_HANDLER_TYPES = {
    Assignment,
    WeakAssignment,
    CAS,
    SideEffectStatement,
    Store,
    ConditionalJump,
    Jump,
    Return,
    DirtyStatement,
}

_DEFAULT_EXPR_HANDLER_TYPES = {
    Call,
    Load,
    BinaryOp,
    UnaryOp,
    Convert,
    ITE,
    DirtyExpression,
    VEXCCallExpression,
    Tmp,
    Register,
    ComboRegister,
    IRegister,
    Reinterpret,
    Const,
    MultiStatementExpression,
    VirtualVariable,
    Phi,
    Extract,
    Insert,
    RustEnum,
    Struct,
    Array,
    FunctionLikeMacro,
    StringLiteral,
}


def _dispatch_key(obj):
    """Resolve a handler-dict key for ``obj``."""
    # Fast path: fat-enum instances are the overwhelming majority of dispatches (e.g., ~4M on ``doit``).
    # Dispatch on the cached ``pykind`` instead of ``kind`` to avoid extra Rust-to-C conversion.
    t = type(obj)
    if t is _RustExpression:
        return _EXPR_KIND_TO_MARKER.get(obj.pykind, _RustExpression)
    if t is _RustStatement:
        return _STMT_KIND_TO_MARKER.get(obj.pykind, _RustStatement)
    # Slow path: pure-Python instances may not expose ``kind``.
    kind = getattr(obj, "kind", None)
    if kind is None:
        return type(obj)
    return _KIND_TO_MARKER.get(kind, type(obj))


_EXPR_MARKERS = (
    Const,
    Tmp,
    Register,
    ComboRegister,
    IRegister,
    VirtualVariable,
    Phi,
    UnaryOp,
    BinaryOp,
    Convert,
    Reinterpret,
    Load,
    ITE,
    Extract,
    Insert,
    Call,
    DirtyExpression,
    VEXCCallExpression,
    MultiStatementExpression,
    StringLiteral,
    Struct,
    RustEnum,
    Array,
    Let,
    Macro,
    FunctionLikeMacro,
    BasePointerOffset,
    StackBaseOffset,
)
_STMT_MARKERS = (
    Assignment,
    WeakAssignment,
    Store,
    Jump,
    ConditionalJump,
    SideEffectStatement,
    Return,
    CAS,
    DirtyStatement,
    Label,
    NoOp,
    IncompleteSwitchCaseHeadStatement,
)
_EXPR_KIND_TO_MARKER: dict = {}
_STMT_KIND_TO_MARKER: dict = {}
_KIND_TO_MARKER: dict = {}
_marker = None
_kind_attr = None
for _marker in _EXPR_MARKERS:
    _kind_attr = _marker.__dict__.get("_kind")
    if _kind_attr is not None:
        _EXPR_KIND_TO_MARKER.setdefault(_kind_attr, _marker)
        _KIND_TO_MARKER.setdefault(_kind_attr, _marker)
for _marker in _STMT_MARKERS:
    _kind_attr = _marker.__dict__.get("_kind")
    if _kind_attr is not None:
        _STMT_KIND_TO_MARKER.setdefault(_kind_attr, _marker)
        # _KIND_TO_MARKER may have an EK collision here -- skip if so.
        if _kind_attr not in _KIND_TO_MARKER:
            _KIND_TO_MARKER.setdefault(_kind_attr, _marker)
del _marker, _kind_attr


#
# Traversal plans
#
# The walkers do not recurse. A default handler is described by a "plan", a tuple ``(children, finish, collect)``:
#
# - ``children(node, expr_idx)`` returns the sub-nodes to visit as a list in *reverse* visiting order (the driver pops
#   from its end), or ``children`` is None for a node without sub-nodes. An expression is ``(expr_idx, expr)``, a
#   statement (only inside a MultiStatementExpression) is ``(stmt_idx, stmt, None)``.
# - ``finish`` computes the result of the node once all sub-nodes are visited: None (the result is None), ``_TOP``
#   (call ``_top``), ``_STMT_TOP`` (call ``_stmt_top``), or a function
#   ``finish(walker, expr_idx, node, stmt_idx, stmt, block, kids, results)``.
# - ``collect`` tells whether ``finish`` needs ``kids`` (the sub-nodes in visiting order) and ``results`` (their
#   results). Reading a field of an AIL node builds new Python objects each time, so the rewriter must compare its
#   results against the very objects that were visited, not against fields that it reads again.
#

_TOP: Any = object()
_STMT_TOP: Any = object()
# the "plan" of a node whose handler is a generator
_GENERATOR_PLAN = (None, None, False)


def _children_assignment(stmt, _idx):
    return [(1, stmt.src), (0, stmt.dst)]


def _children_CAS(stmt, _idx):
    kids = [(0, stmt.addr), (1, stmt.data_lo)]
    data_hi = stmt.data_hi
    if data_hi is not None:
        kids.append((2, data_hi))
    kids.append((3, stmt.expd_lo))
    expd_hi = stmt.expd_hi
    if expd_hi is not None:
        kids.append((4, expd_hi))
    kids.append((5, stmt.old_lo))
    old_hi = stmt.old_hi
    if old_hi is not None:
        kids.append((6, old_hi))
    kids.reverse()
    return kids


def _children_SideEffectStatement(stmt, _idx):
    return [(0, stmt.expr)]


def _children_SideEffectStatement_rewriter(stmt, _idx):
    ret_expr = stmt.ret_expr
    if ret_expr is not None:
        return [(-1, ret_expr), (0, stmt.expr)]
    return [(0, stmt.expr)]


def _children_Store(stmt, _idx):
    guard = stmt.guard
    if guard is not None:
        return [(2, guard), (1, stmt.data), (0, stmt.addr)]
    return [(1, stmt.data), (0, stmt.addr)]


def _children_Jump(stmt, _idx):
    return [(0, stmt.target)]


def _children_ConditionalJump(stmt, _idx):
    kids = []
    false_target = stmt.false_target
    if false_target is not None:
        kids.append((2, false_target))
    true_target = stmt.true_target
    if true_target is not None:
        kids.append((1, true_target))
    kids.append((0, stmt.condition))
    return kids


def _children_Return(stmt, _idx):
    ret_exprs = stmt.ret_exprs
    if not ret_exprs:
        return []
    kids = list(enumerate(ret_exprs))
    kids.reverse()
    return kids


def _children_DirtyStatement(stmt, _idx):
    return [(0, stmt.dirty)]


def _children_Load(expr, _idx):
    return [(0, expr.addr)]


def _children_Call(expr, _idx):
    args = expr.args
    kids = list(enumerate(args)) if args else []
    kids.reverse()
    target = expr.target
    if not isinstance(target, str):
        kids.append((-1, target))
    return kids


def _children_BinaryOp(expr, _idx):
    ops = expr.operands
    return [(1, ops[1]), (0, ops[0])]


def _children_UnaryOp(expr, _idx):
    return [(0, expr.operand)]


def _children_conversion(expr, idx):
    # Convert and Reinterpret pass their own index on to their operand
    return [(idx, expr.operand)]


def _children_ITE(expr, _idx):
    return [(2, expr.iffalse), (1, expr.iftrue), (0, expr.cond)]


def _children_IRegister(expr, _idx):
    return [(0, expr.reg_offset)]


def _children_Phi(expr, _idx):
    kids = [(idx, vvar) for idx, (_, vvar) in enumerate(expr.src_and_vvars) if vvar is not None]
    kids.reverse()
    return kids


def _children_MultiStatementExpression(expr, _idx):
    kids: list = [(idx, stmt_, None) for idx, stmt_ in enumerate(expr.stmts)]
    kids.append((0, expr.expr))
    kids.reverse()
    return kids


def _children_DirtyExpression(expr, _idx):
    ops = expr.operands
    kids = list(enumerate(ops))
    guard = expr.guard
    if guard is not None:
        kids.append((len(ops) + 1, guard))
    kids.reverse()
    return kids


def _children_DirtyExpression_rewriter(expr, _idx):
    kids = [(0, operand) for operand in expr.operands]
    guard = expr.guard
    if guard is not None:
        kids.append((2, guard))
    kids.reverse()
    return kids


def _children_operands(expr, _idx):
    kids = list(enumerate(expr.operands))
    kids.reverse()
    return kids


def _children_Extract(expr, _idx):
    return [(1, expr.offset), (0, expr.base)]


def _children_Insert(expr, _idx):
    return [(2, expr.value), (1, expr.offset), (0, expr.base)]


def _children_RustEnum(expr, _idx):
    kids = list(enumerate(expr.fields))
    kids.reverse()
    return kids


def _children_Struct(expr, _idx):
    kids = list(enumerate(expr.fields.values()))
    kids.reverse()
    return kids


def _children_Array(expr, _idx):
    kids = list(enumerate(expr.elements))
    kids.reverse()
    return kids


def _children_FunctionLikeMacro(expr, _idx):
    args = expr.args
    if not args:
        return []
    kids = list(enumerate(args))
    kids.reverse()
    return kids


def _children_ComboRegister(expr, _idx):
    kids = list(enumerate(expr.registers))
    kids.reverse()
    return kids


_STMT_CHILDREN: dict[type, Callable] = {
    Assignment: _children_assignment,
    WeakAssignment: _children_assignment,
    CAS: _children_CAS,
    SideEffectStatement: _children_SideEffectStatement,
    Store: _children_Store,
    Jump: _children_Jump,
    ConditionalJump: _children_ConditionalJump,
    Return: _children_Return,
    DirtyStatement: _children_DirtyStatement,
}

_EXPR_CHILDREN: dict[type, Callable | None] = {
    Load: _children_Load,
    Call: _children_Call,
    BinaryOp: _children_BinaryOp,
    UnaryOp: _children_UnaryOp,
    Convert: _children_conversion,
    Reinterpret: _children_conversion,
    ITE: _children_ITE,
    Tmp: None,
    Register: None,
    IRegister: _children_IRegister,
    Const: None,
    VirtualVariable: None,
    Phi: _children_Phi,
    MultiStatementExpression: _children_MultiStatementExpression,
    DirtyExpression: _children_DirtyExpression,
    VEXCCallExpression: _children_operands,
    Extract: _children_Extract,
    Insert: _children_Insert,
    RustEnum: _children_RustEnum,
    Struct: _children_Struct,
    Array: _children_Array,
    FunctionLikeMacro: _children_FunctionLikeMacro,
    StringLiteral: None,
    ComboRegister: _children_ComboRegister,
}

assert _STMT_CHILDREN.keys() == _DEFAULT_STMT_HANDLER_TYPES
assert _EXPR_CHILDREN.keys() == _DEFAULT_EXPR_HANDLER_TYPES


class AILBlockWalker[ExprType, StmtType, BlockType]:
    """
    Walks all statements and expressions of an AIL node and construct arbitrary values based on them.

    Handlers that are passed to the constructor or assigned to `stmt_handlers` and `expr_handlers` replace the default
    handler tables. Otherwise, `stmt_handlers` and `expr_handlers` hold per-instance overrides of the `_handle_*`
    methods of the class.
    Overriding handler methods in a new class is the fastest approach.

    The walk itself is iterative: the default handlers keep the nodes that they still have to visit on an explicit
    stack, so the depth of an expression is not limited by the recursion limit of the interpreter. A handler that a
    subclass overrides is called like any other method. When it calls `_handle_expr`, `_handle_stmt`, or the handler of
    its base class, it starts a nested walk, which costs interpreter stack for each such handler on the path from the
    root. A handler avoids that by being a generator: it yields the arguments of `_handle_expr` (a 5-tuple) or of
    `_handle_stmt` (a 3-tuple) for each node that it wants walked, receives the result of that walk, and returns its
    own result. `_iter_expr_default` and `_iter_stmt_default` are the generator forms of the default handlers::

        def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
            if expr.op == "Add":
                self.adds += 1
            return (yield from self._iter_expr_default(expr_idx, expr, stmt_idx, stmt, block))

    A subclass that overrides a generator handler must call it with ``yield from`` as well.
    """

    _default_stmt_funcs: dict[type, Callable]
    _default_expr_funcs: dict[type, Callable]
    # What to do with a node, by type and by pykind (int): either the plan of the default handler, when the class
    # does not override it, or the handler function of the class.
    _stmt_dispatch: dict
    _expr_dispatch: dict
    _expr_dispatch_by_type: dict
    # What `_drive` needs to know about the class: the three dispatch tables, whether `_handle_expr` of the class walks
    # the result of a handler again (see AILBlockRewriter), and whether the class overrides `_handle_expr` and
    # `_handle_stmt`, which then must see every node.
    _drive_config: tuple
    # The plans of the default handlers of this family of walkers
    _default_plans: ClassVar[dict[type, tuple]] = {
        **{t: (children, _STMT_TOP, False) for t, children in _STMT_CHILDREN.items()},
        **{t: (children, _TOP, False) for t, children in _EXPR_CHILDREN.items()},
    }
    # Expression types that a subclass handles in addition to `_DEFAULT_EXPR_HANDLER_TYPES`
    _extra_expr_handler_types: ClassVar[tuple[type, ...]] = ()

    def __init__(self, stmt_handlers=None, expr_handlers=None):
        self._stmt_handlers: dict[type, Callable[[int, Any, Block | None], StmtType]] | None = stmt_handlers or None
        self._expr_handlers: dict[type, Callable[[int, Any, int, Statement | None, Block | None], ExprType]] | None = (
            expr_handlers or None
        )
        # Handlers added through `stmt_handlers` and `expr_handlers`. The methods of the class handle all other types.
        self._stmt_overrides: dict[type, Callable[[int, Any, Block | None], StmtType]] | None = None
        self._expr_overrides: dict[type, Callable[[int, Any, int, Statement | None, Block | None], ExprType]] | None = (
            None
        )

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cls.rebuild_default_handler_funcs()

    @classmethod
    def rebuild_default_handler_funcs(cls) -> None:
        cls._default_stmt_funcs = {t: getattr(cls, f"_handle_{t.__name__}") for t in _DEFAULT_STMT_HANDLER_TYPES}
        cls._default_expr_funcs = {
            t: getattr(cls, f"_handle_{t.__name__}")
            for t in (*_DEFAULT_EXPR_HANDLER_TYPES, *cls._extra_expr_handler_types)
        }

        # A handler that the class inherits unchanged from AILBlockWalker is walked by its plan
        base = AILBlockWalker.__dict__
        plans = cls._default_plans

        def entry(t: type, func: Callable):
            return plans[t] if func is base.get(f"_handle_{t.__name__}") else func

        cls._stmt_dispatch = {
            k: entry(t, f) for t, f in cls._default_stmt_funcs.items() if (k := t.__dict__.get("_kind")) is not None
        }
        cls._expr_dispatch_by_type = {t: entry(t, f) for t, f in cls._default_expr_funcs.items()}
        cls._expr_dispatch = {
            k: e for t, e in cls._expr_dispatch_by_type.items() if (k := t.__dict__.get("_kind")) is not None
        }

        fixpoint = getattr(cls._handle_expr, "inline_fixpoint", None)
        cls._drive_config = (
            cls._expr_dispatch,
            cls._expr_dispatch_by_type,
            cls._stmt_dispatch,
            bool(fixpoint),
            fixpoint is None,
            cls._handle_stmt is not base["_handle_stmt"],
        )

    @property
    def stmt_handlers(self) -> dict[type, Callable[[int, Any, Block | None], StmtType]]:
        if self._stmt_handlers is not None:
            return self._stmt_handlers
        if self._stmt_overrides is None:
            self._stmt_overrides = {}
        return self._stmt_overrides

    @stmt_handlers.setter
    def stmt_handlers(self, value) -> None:
        self._stmt_handlers = value

    @property
    def expr_handlers(self) -> dict[type, Callable[[int, Any, int, Statement | None, Block | None], ExprType]]:
        if self._expr_handlers is not None:
            return self._expr_handlers
        if self._expr_overrides is None:
            self._expr_overrides = {}
        return self._expr_overrides

    @expr_handlers.setter
    def expr_handlers(self, value) -> None:
        self._expr_handlers = value

    def reset(self) -> None:
        """
        Reset per-walk state variables so that this walker can be reused for another walk. Subclasses that updates
        state across a walk must override this to clear that state.
        """

    def walk(self, block: Block) -> BlockType:
        i = 0
        results = []
        while i < len(block.statements):
            stmt = block.statements[i]
            results.append(self._handle_stmt(i, stmt, block))
            i += 1
        return self._handle_block_end(results, block)

    @abstractmethod
    def _handle_block_end(self, stmt_results: list[StmtType], block: Block) -> BlockType:
        raise NotImplementedError

    def walk_statement(self, stmt: Statement, block: Block | None = None, stmt_idx: int = 0) -> StmtType:
        return self._handle_stmt(stmt_idx, stmt, block)

    def walk_expression(
        self,
        expr: Expression,
        stmt_idx: int | None = None,
        stmt: Statement | None = None,
        block: Block | None = None,
    ) -> ExprType:
        return self._handle_expr(0, expr, stmt_idx or 0, stmt, block)

    def _handle_stmt(self, stmt_idx: int, stmt: Statement, block: Block | None) -> StmtType:
        # Dispatch on the cached ``pykind`` int directly (~1M/decompile), without a ``_dispatch_key`` frame.
        handlers = self._stmt_handlers
        if handlers is None:
            overrides = self._stmt_overrides
            handler = overrides.get(_STMT_KIND_TO_MARKER.get(stmt.pykind, _RustStatement)) if overrides else None
            if handler is None:
                entry = self._stmt_dispatch.get(stmt.pykind)
                if entry is None:
                    return self._stmt_top(stmt_idx, stmt, block)
                if type(entry) is tuple:
                    return self._drive(entry, stmt_idx, stmt, stmt_idx, stmt, block)
                value = entry(self, stmt_idx, stmt, block)
            else:
                value = handler(stmt_idx, stmt, block)
        else:
            handler = handlers.get(_STMT_KIND_TO_MARKER.get(stmt.pykind, _RustStatement))
            if handler is None:
                return self._stmt_top(stmt_idx, stmt, block)
            value = handler(stmt_idx, stmt, block)
        if type(value) is GeneratorType:
            return self._drive(_GENERATOR_PLAN, stmt_idx, stmt, stmt_idx, stmt, block, value.send)
        return value  # type: ignore[return-value]

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        # A Rust expression (the common case) dispatches on the cached ``pykind`` int.
        handlers = self._expr_handlers
        if handlers is None:
            overrides = self._expr_overrides
            handler = None
            if overrides:
                handler = overrides.get(
                    _EXPR_KIND_TO_MARKER.get(expr.pykind, _RustExpression)
                    if type(expr) is _RustExpression
                    else _dispatch_key(expr)
                )
            if handler is None:
                if type(expr) is _RustExpression:
                    entry = self._expr_dispatch.get(expr.pykind)
                else:
                    entry = self._expr_dispatch_by_type.get(_dispatch_key(expr))
                if entry is None:
                    return self._top(expr_idx, expr, stmt_idx, stmt, block)
                if type(entry) is tuple:
                    if entry[0] is not None:
                        return self._drive(entry, expr_idx, expr, stmt_idx, stmt, block)
                    # no sub-nodes
                    finish = entry[1]
                    if finish is None:
                        return None  # type: ignore[return-value]
                    if finish is _TOP:
                        return self._top(expr_idx, expr, stmt_idx, stmt, block)
                    return finish(self, expr_idx, expr, stmt_idx, stmt, block, None, None)
                value = entry(self, expr_idx, expr, stmt_idx, stmt, block)
            else:
                value = handler(expr_idx, expr, stmt_idx, stmt, block)
        else:
            handler = handlers.get(
                _EXPR_KIND_TO_MARKER.get(expr.pykind, _RustExpression)
                if type(expr) is _RustExpression
                else _dispatch_key(expr)
            )
            if handler is None:
                return self._top(expr_idx, expr, stmt_idx, stmt, block)
            value = handler(expr_idx, expr, stmt_idx, stmt, block)
        if type(value) is GeneratorType:
            return self._drive(_GENERATOR_PLAN, expr_idx, expr, stmt_idx, stmt, block, value.send)
        return value  # type: ignore[return-value]

    # `_drive` dispatches the nodes itself as long as a class has this `_handle_expr`. The value tells if the result
    # of a handler is walked again.
    _handle_expr.inline_fixpoint = False  # type: ignore[attr-defined]

    def _drive(  # pylint:disable=too-many-branches,too-many-statements
        self,
        plan: tuple,
        expr_idx: int,
        node: Any,
        stmt_idx: int,
        stmt: Any,
        block: Block | None,
        gen: Any = None,
    ) -> Any:
        """
        Walk the sub-nodes of a node without recursion and return the result of the node.

        Each frame is a node whose sub-nodes are being walked. The current frame lives in local variables; the frames
        of its ancestors are on `stack`. A frame is either a plan frame, which visits the nodes left in `todo` and then
        computes the result of `node` with `finish`, or a generator frame, which asks the generator of a handler for
        the next node to visit.

        :param plan: The plan of the default handler to walk `node` with.
        :param gen:  The `send` method of the generator of a handler of `node`, to walk `node` with that handler
                     instead. `plan` is _GENERATOR_PLAN then.
        """

        expr_dispatch, expr_dispatch_by_type, stmt_dispatch, fixpoint, custom_expr, custom_stmt = self._drive_config
        # A custom `_handle_expr` or `_handle_stmt` must see all nodes. Some users assign them to the walker object.
        attrs = self.__dict__
        if "_handle_expr" in attrs:
            custom_expr = True
        if "_handle_stmt" in attrs:
            custom_stmt = True

        children, finish, collect = plan
        kids: Any = None
        results: Any = None
        if children is None:
            todo: list[Any] = []
        else:
            todo = children(node, expr_idx)
            if collect:
                kids = todo[::-1]
                results = []

            if custom_expr:
                # `_handle_expr` of the class walks every sub-node, so there are no frames to keep
                while todo:
                    item = todo.pop()
                    if len(item) == 2:
                        value = self._handle_expr(item[0], item[1], stmt_idx, stmt, block)
                    else:
                        value = self._handle_stmt(*item)
                    if collect:
                        results.append(value)
                if finish is None:
                    return None
                if finish is _TOP:
                    return self._top(expr_idx, node, stmt_idx, stmt, block)
                if finish is _STMT_TOP:
                    return self._stmt_top(stmt_idx, node, block)
                return finish(self, expr_idx, node, stmt_idx, stmt, block, kids, results)

        redo = 0  # how often the node that the frame is visiting was walked again
        fix = False  # whether the result of the frame may have to be walked again
        value: Any = None  # the result of the last node, and what the generator receives next
        child: Any = None  # the node to visit
        item: Any
        c_block = None  # the block of a statement to visit
        c_fix = False  # whether the result of the node to visit may have to be walked again

        # Whether the frame may visit the sub-nodes of its sub-nodes itself: when nothing happens after the sub-nodes of
        # a node were visited (its `finish` is None), and the frame does not want the result of the node (None)
        can_flatten = not (custom_expr or fixpoint)
        flat = can_flatten and results is None and gen is None

        stack: list[tuple] = []
        push = stack.append
        pop = stack.pop

        while True:
            #
            # Get the next node to visit: `child`
            #
            if todo:
                item = todo.pop()
                child = item[1]
                if flat and type(child) is _RustExpression and self._expr_handlers is None and not self._expr_overrides:
                    # the fast path of AILBlockViewer
                    entry = expr_dispatch.get(child.pykind)
                    if type(entry) is tuple:
                        if entry[1] is None:
                            children = entry[0]
                            if children is not None:
                                todo += children(child, item[0])
                            continue
                    elif entry is not None:
                        # a handler of the class. The frame does not want its result, unless it is a generator.
                        value = entry(self, item[0], child, stmt_idx, stmt, block)
                        if type(value) is not GeneratorType:
                            continue
                        push((node, expr_idx, stmt_idx, stmt, block, todo, gen, finish, kids, results, redo, fix))
                        node = child
                        expr_idx = item[0]
                        todo = []
                        gen = value.send
                        finish = kids = results = None
                        redo = 0
                        fix = flat = False
                        value = None
                        continue
                if type(child) is _RustExpression or len(item) == 2:
                    c_idx = item[0]
                    is_expr = True
                else:
                    c_idx, child, c_block = item
                    is_expr = False
            elif gen is None:
                # the frame is complete
                if finish is None:
                    value = None
                elif finish is _TOP:
                    value = self._top(expr_idx, node, stmt_idx, stmt, block)  # type: ignore[arg-type]
                elif finish is _STMT_TOP:
                    value = self._stmt_top(stmt_idx, node, block)
                else:
                    value = finish(self, expr_idx, node, stmt_idx, stmt, block, kids, results)
                if not stack:
                    return value
                child = node
                c_idx = expr_idx
                c_fix = fix
                node, expr_idx, stmt_idx, stmt, block, todo, gen, finish, kids, results, redo, fix = pop()
                flat = can_flatten and results is None and gen is None
                is_expr = None
            else:
                try:
                    item = gen(value)
                except StopIteration as ex:
                    # the frame is complete
                    value = ex.value
                    if not stack:
                        return value
                    child = node
                    c_idx = expr_idx
                    c_fix = fix
                    node, expr_idx, stmt_idx, stmt, block, todo, gen, finish, kids, results, redo, fix = pop()
                    flat = can_flatten and results is None and gen is None
                    is_expr = None
                else:
                    if len(item) == 5:
                        c_idx, child, stmt_idx, stmt, block = item
                        is_expr = True
                    else:
                        c_idx, child, c_block = item
                        is_expr = False

            #
            # Dispatch `child`: this either gives its result right away or opens a frame for it
            #
            if is_expr:
                called = False
                if custom_expr:
                    c_fix = False
                    called = True
                    value = self._handle_expr(c_idx, child, stmt_idx, stmt, block)
                else:
                    c_fix = fixpoint
                    handler = None
                    handlers = self._expr_handlers
                    if handlers is None:
                        overrides = self._expr_overrides
                        if overrides:
                            handler = overrides.get(
                                _EXPR_KIND_TO_MARKER.get(child.pykind, _RustExpression)
                                if type(child) is _RustExpression
                                else _dispatch_key(child)
                            )
                        if handler is None:
                            if type(child) is _RustExpression:
                                entry = expr_dispatch.get(child.pykind)
                            else:
                                entry = expr_dispatch_by_type.get(_dispatch_key(child))
                            if type(entry) is tuple:
                                children, c_finish, collect = entry
                                if children is None:
                                    if c_finish is None:
                                        value = None
                                    elif c_finish is _TOP:
                                        value = self._top(c_idx, child, stmt_idx, stmt, block)
                                    else:
                                        value = c_finish(self, c_idx, child, stmt_idx, stmt, block, None, None)
                                else:
                                    push(
                                        (
                                            node,
                                            expr_idx,
                                            stmt_idx,
                                            stmt,
                                            block,
                                            todo,
                                            gen,
                                            finish,
                                            kids,
                                            results,
                                            redo,
                                            fix,
                                        )
                                    )
                                    node = child
                                    expr_idx = c_idx
                                    todo = children(child, c_idx)
                                    gen = None
                                    finish = c_finish
                                    if collect:
                                        kids = todo[::-1]
                                        results = []
                                    else:
                                        kids = results = None
                                    redo = 0
                                    fix = c_fix
                                    flat = can_flatten and not collect
                                    continue
                            elif entry is None:
                                value = self._top(c_idx, child, stmt_idx, stmt, block)
                            else:
                                called = True
                                value = entry(self, c_idx, child, stmt_idx, stmt, block)
                        else:
                            called = True
                            value = handler(c_idx, child, stmt_idx, stmt, block)
                    else:
                        handler = handlers.get(
                            _EXPR_KIND_TO_MARKER.get(child.pykind, _RustExpression)
                            if type(child) is _RustExpression
                            else _dispatch_key(child)
                        )
                        if handler is None:
                            value = self._top(c_idx, child, stmt_idx, stmt, block)
                        else:
                            called = True
                            value = handler(c_idx, child, stmt_idx, stmt, block)
                if called and type(value) is GeneratorType:
                    push((node, expr_idx, stmt_idx, stmt, block, todo, gen, finish, kids, results, redo, fix))
                    node = child
                    expr_idx = c_idx
                    todo = []
                    gen = value.send
                    finish = kids = results = None
                    redo = 0
                    fix = c_fix
                    flat = False
                    value = None
                    continue

            elif is_expr is False:
                c_fix = False
                called = True
                if custom_stmt:
                    value = self._handle_stmt(c_idx, child, c_block)  # type: ignore[arg-type]
                else:
                    handler = None
                    handlers = self._stmt_handlers
                    if handlers is None:
                        overrides = self._stmt_overrides
                        if overrides:
                            handler = overrides.get(_STMT_KIND_TO_MARKER.get(child.pykind, _RustStatement))
                        if handler is None:
                            entry = stmt_dispatch.get(child.pykind)
                            if entry is None:
                                called = False
                                value = self._stmt_top(c_idx, child, c_block)  # type: ignore[arg-type]
                            elif type(entry) is tuple:
                                children, c_finish, collect = entry
                                push(
                                    (node, expr_idx, stmt_idx, stmt, block, todo, gen, finish, kids, results, redo, fix)
                                )
                                node = stmt = child
                                expr_idx = stmt_idx = c_idx
                                block = c_block
                                todo = children(child, c_idx)
                                gen = None
                                finish = c_finish
                                if collect:
                                    kids = todo[::-1]
                                    results = []
                                else:
                                    kids = results = None
                                redo = 0
                                fix = False
                                flat = can_flatten and not collect
                                continue
                            else:
                                value = entry(self, c_idx, child, c_block)
                        else:
                            value = handler(c_idx, child, c_block)
                    else:
                        handler = handlers.get(_STMT_KIND_TO_MARKER.get(child.pykind, _RustStatement))
                        if handler is None:
                            called = False
                            value = self._stmt_top(c_idx, child, c_block)  # type: ignore[arg-type]
                        else:
                            value = handler(c_idx, child, c_block)
                if called and type(value) is GeneratorType:
                    push((node, expr_idx, stmt_idx, stmt, block, todo, gen, finish, kids, results, redo, fix))
                    node = child
                    expr_idx = c_idx
                    todo = []
                    gen = value.send
                    finish = kids = results = None
                    redo = 0
                    fix = False
                    flat = False
                    value = None
                    continue

            #
            # Hand `value`, the result of `child`, to the frame
            #
            if c_fix:
                # See AILBlockRewriter._handle_expr
                if value is not child:
                    redo += 1
                    if redo < 16 and not (
                        isinstance(value, Expression) and isinstance(child, Expression) and value.likes(child)
                    ):
                        todo.append((c_idx, value))
                        continue
                redo = 0
            if results is not None:
                results.append(value)

    def _iter_expr_default(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        """
        The default handler of an expression as a generator, for generator handlers:
        ``result = yield from self._iter_expr_default(expr_idx, expr, stmt_idx, stmt, block)``.
        """
        plan = self._default_plans.get(_dispatch_key(expr))
        if plan is None:
            return self._top(expr_idx, expr, stmt_idx, stmt, block)
        children, finish, _ = plan
        kids = [] if children is None else children(expr, expr_idx)[::-1]
        results = []
        for kid in kids:
            results.append((yield kid if len(kid) == 3 else (kid[0], kid[1], stmt_idx, stmt, block)))
        if finish is None:
            return None
        if finish is _TOP:
            return self._top(expr_idx, expr, stmt_idx, stmt, block)
        return finish(self, expr_idx, expr, stmt_idx, stmt, block, kids, results)

    def _iter_stmt_default(self, stmt_idx: int, stmt: Statement, block: Block | None):
        """
        The default handler of a statement as a generator, for generator handlers:
        ``result = yield from self._iter_stmt_default(stmt_idx, stmt, block)``.
        """
        plan = self._default_plans.get(_dispatch_key(stmt))
        if plan is None:
            return self._stmt_top(stmt_idx, stmt, block)
        children, finish, _ = plan
        kids = children(stmt, stmt_idx)[::-1]
        results = []
        for idx, expr in kids:
            results.append((yield (idx, expr, stmt_idx, stmt, block)))
        if finish is None:
            return None
        if finish is _STMT_TOP:
            return self._stmt_top(stmt_idx, stmt, block)
        return finish(self, stmt_idx, stmt, stmt_idx, stmt, block, kids, results)

    @abstractmethod
    def _top(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        raise NotImplementedError

    @abstractmethod
    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None) -> StmtType:
        raise NotImplementedError

    #
    # Default handlers
    #
    # A walk does not call these, it follows the plans of the class. They are what a subclass overrides, and what an
    # overriding handler calls to get the default behavior.
    #

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[Assignment], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_WeakAssignment(self, stmt_idx: int, stmt: WeakAssignment, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[WeakAssignment], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_CAS(self, stmt_idx: int, stmt: CAS, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[CAS], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_SideEffectStatement(self, stmt_idx: int, stmt: SideEffectStatement, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[SideEffectStatement], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx: int, stmt: Store, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[Store], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_Jump(self, stmt_idx: int, stmt: Jump, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[Jump], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_ConditionalJump(self, stmt_idx: int, stmt: ConditionalJump, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[ConditionalJump], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_Return(self, stmt_idx: int, stmt: Return, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[Return], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_DirtyStatement(self, stmt_idx: int, stmt: DirtyStatement, block: Block | None) -> StmtType:
        return self._drive(self._default_plans[DirtyStatement], stmt_idx, stmt, stmt_idx, stmt, block)

    def _handle_Load(
        self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Load], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Call(
        self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Call], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_BinaryOp(
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[BinaryOp], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_UnaryOp(
        self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[UnaryOp], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Convert(
        self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Convert], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Reinterpret(
        self, expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Reinterpret], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_ITE(
        self, expr_idx: int, expr: ITE, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[ITE], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Tmp(
        self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Tmp], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Register(
        self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Register], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_IRegister(
        self, expr_idx: int, expr: IRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[IRegister], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Const(
        self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Const], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[VirtualVariable], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Phi(
        self, expr_idx: int, expr: Phi, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Phi], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_MultiStatementExpression(
        self, expr_idx, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[MultiStatementExpression], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[DirtyExpression], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[VEXCCallExpression], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Extract(
        self, expr_idx: int, expr: Extract, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Extract], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Insert(
        self, expr_idx: int, expr: Insert, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._drive(self._default_plans[Insert], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_RustEnum(
        self, expr_idx: int, expr: RustEnum, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return self._drive(self._default_plans[RustEnum], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Struct(self, expr_idx: int, expr: Struct, stmt_idx: int, stmt: Statement | None, block: Block | None):
        return self._drive(self._default_plans[Struct], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Array(self, expr_idx: int, expr: Array, stmt_idx: int, stmt: Statement | None, block: Block | None):
        return self._drive(self._default_plans[Array], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_FunctionLikeMacro(
        self, expr_idx: int, expr: FunctionLikeMacro, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return self._drive(self._default_plans[FunctionLikeMacro], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_StringLiteral(
        self, expr_idx: int, expr: StringLiteral, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return self._drive(self._default_plans[StringLiteral], expr_idx, expr, stmt_idx, stmt, block)

    def _handle_ComboRegister(
        self, expr_idx: int, expr: ComboRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return self._drive(self._default_plans[ComboRegister], expr_idx, expr, stmt_idx, stmt, block)


# __init_subclass__ only runs for subclasses; build the base class's default handler tables explicitly.
AILBlockWalker.rebuild_default_handler_funcs()


class AILBlockViewer(AILBlockWalker[None, None, None]):
    """
    Walks all statements and expressions of an AIL node and do nothing.
    """

    # The default handlers only visit the sub-nodes
    _default_plans: ClassVar[dict[type, tuple]] = {
        **{t: (children, None, False) for t, children in _STMT_CHILDREN.items()},
        **{t: (children, None, False) for t, children in _EXPR_CHILDREN.items()},
    }

    def _top(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        return None

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None):
        return None

    def _handle_block_end(self, stmt_results: list[None], block: Block):
        return None


#
# The default handlers of AILBlockRewriter: rebuild a node if the walk replaced any of its sub-nodes. `kids` are the
# sub-nodes that were walked, as (index, node) in visiting order, and `results` are what the walk made of them.
#


def _rebuild_Assignment(self, _idx, stmt: Assignment, stmt_idx, _stmt, block, kids, results) -> Statement:
    dst, src = results
    assert isinstance(dst, Atom)
    if dst != kids[0][1] or src != kids[1][1]:
        return Assignment(stmt.idx, dst, src, **stmt.tags)
    return stmt


def _rebuild_WeakAssignment(self, _idx, stmt: WeakAssignment, stmt_idx, _stmt, block, kids, results) -> Statement:
    dst, src = results
    assert isinstance(dst, Atom)
    if dst != kids[0][1] or src != kids[1][1]:
        return WeakAssignment(stmt.idx, dst, src, **stmt.tags)
    return stmt


def _rebuild_CAS(self, _idx, stmt: CAS, stmt_idx, _stmt, block, kids, results) -> Statement:
    # the index of a sub-node tells which field it is; the optional fields that are None are not walked
    new: list = [None] * 7
    changed = False
    for (slot, old), result in zip(kids, results):
        new[slot] = result
        changed |= result != old
    addr, data_lo, data_hi, expd_lo, expd_hi, old_lo, old_hi = new
    assert isinstance(old_lo, Atom)
    assert old_hi is None or isinstance(old_hi, Atom)

    if changed:
        return CAS(
            stmt.idx,
            addr,
            data_lo,
            data_hi,
            expd_lo,
            expd_hi,
            old_lo,
            old_hi,
            stmt.endness,
            **stmt.tags,
        )
    return stmt


def _rebuild_SideEffectStatement(
    self, _idx, stmt: SideEffectStatement, stmt_idx, _stmt, block, kids, results
) -> Statement:
    expr_in = kids[0][1]
    new_expr = results[0]
    changed = new_expr != expr_in

    new_ret_expr = None
    if len(kids) == 2:
        new_ret_expr = results[1]
        if new_ret_expr is not None and new_ret_expr != kids[1][1]:
            changed = True

    if changed:
        # ``FunctionLikeMacro`` is included because it is a Call-shaped expression that may legitimately replace a
        # Call inside a SideEffectStatement (e.g. format_macro_simplifier rewrites ``stmt.expr`` from a Call to
        # ``format!(...)``). Before the ailment Rust flatten, FunctionLikeMacro inherited from Call via the pyclass
        # hierarchy and matched ``isinstance(_, Call)`` automatically; after the flatten the union must be explicit.
        side_effect_expr: Call = new_expr if isinstance(new_expr, (Call, FunctionLikeMacro)) else expr_in
        return SideEffectStatement(
            stmt.idx,
            side_effect_expr,
            ret_expr=new_ret_expr,
            fp_ret_expr=stmt.fp_ret_expr,
            **stmt.tags,
        )
    return stmt


def _rebuild_Store(self, _idx, stmt: Store, stmt_idx, _stmt, block, kids, results) -> Statement:
    addr, data = results[0], results[1]
    guard = results[2] if len(kids) == 3 else None
    if any(result != old for (_, old), result in zip(kids, results)):
        return Store(
            stmt.idx,
            addr,
            data,
            stmt.size,
            stmt.endness,
            guard=guard,
            **stmt.tags,
        )
    return stmt


def _rebuild_Jump(self, _idx, stmt: Jump, stmt_idx, _stmt, block, kids, results) -> Statement:
    target = results[0]
    if target != kids[0][1]:
        return Jump(
            stmt.idx,
            target,
            target_idx=stmt.target_idx,
            **stmt.tags,
        )
    return stmt


def _rebuild_ConditionalJump(self, _idx, stmt: ConditionalJump, stmt_idx, _stmt, block, kids, results) -> Statement:
    # the index of a sub-node tells which field it is; the targets that are None are not walked
    new: list = [None] * 3
    changed = False
    for (slot, old), result in zip(kids, results):
        new[slot] = result
        changed |= result != old

    if changed:
        return ConditionalJump(
            stmt.idx,
            new[0],
            new[1],
            new[2],
            true_target_idx=stmt.true_target_idx,
            false_target_idx=stmt.false_target_idx,
            **stmt.tags,
        )
    return stmt


def _rebuild_Return(self, _idx, stmt: Return, stmt_idx, _stmt, block, kids, results) -> Statement:
    if any(result != old for (_, old), result in zip(kids, results)):
        return Return(stmt.idx, results, **stmt.tags)
    return stmt


def _rebuild_DirtyStatement(self, _idx, stmt: DirtyStatement, stmt_idx, _stmt, block, kids, results) -> Statement:
    dirty = results[0]
    assert isinstance(dirty, DirtyExpression)
    if dirty != kids[0][1]:
        return DirtyStatement(stmt.idx, dirty, **stmt.tags)
    return stmt


def _rebuild_Load(self, expr_idx, expr: Load, stmt_idx, stmt, block, kids, results) -> Expression:
    addr = results[0]
    if addr != kids[0][1]:
        new_expr = expr.copy()
        new_expr.addr = addr
        return new_expr
    return expr


def _rebuild_ComboRegister(self, expr_idx, expr: ComboRegister, stmt_idx, stmt, block, kids, results) -> Expression:
    changed = False
    new_regs = []
    for (_, reg), new_reg in zip(kids, results):
        if new_reg and new_reg is not reg:
            changed = True
            new_regs.append(new_reg)
        else:
            new_regs.append(reg)

    if changed:
        new_expr = expr.copy()
        new_expr.registers = new_regs
        return new_expr
    return expr


def _rebuild_Call(self, expr_idx, expr: Call, stmt_idx, stmt, block, kids, results) -> Expression:
    # a target that is an expression is walked first, with index -1
    has_target = bool(kids) and kids[0][0] == -1
    changed = has_target and results[0] != kids[0][1]
    if not changed:
        changed = any(result is not old for (_, old), result in zip(kids[has_target:], results[has_target:]))

    if changed:
        args_in = expr.args
        new_expr = expr.copy()
        new_expr.target = results[0] if has_target else expr.target
        new_expr.args = None if args_in is None else results[has_target:]
        return new_expr
    return expr


def _rebuild_BinaryOp(self, expr_idx, expr: BinaryOp, stmt_idx, stmt, block, kids, results) -> Expression:
    operand_0, operand_1 = results
    if operand_0 != kids[0][1] or operand_1 != kids[1][1]:
        new_expr = expr.copy()
        new_expr.operands = (operand_0, operand_1)
        assert operand_0 is not None
        new_expr.depth = max(operand_0.depth, operand_1.depth) + 1
        return new_expr
    return expr


def _rebuild_UnaryOp(self, expr_idx, expr: UnaryOp, stmt_idx, stmt, block, kids, results) -> Expression:
    new_operand = results[0]
    if new_operand != kids[0][1]:
        new_expr = expr.copy()
        new_expr.operand = new_operand
        return new_expr
    return expr


def _rebuild_IRegister(self, expr_idx, expr: IRegister, stmt_idx, stmt, block, kids, results) -> Expression:
    new_reg_offset = results[0]
    if new_reg_offset != kids[0][1]:
        new_expr = expr.copy()
        new_expr.reg_offset = new_reg_offset
        return new_expr
    return expr


def _rebuild_Convert(self, expr_idx, expr: Convert, stmt_idx, stmt, block, kids, results) -> Expression:
    new_operand = results[0]
    if new_operand != kids[0][1]:
        return Convert(
            expr.idx,
            expr.from_bits,
            expr.to_bits,
            expr.is_signed,
            new_operand,
            from_type=expr.from_type,
            to_type=expr.to_type,
            rounding_mode=expr.rounding_mode,
            vector_count=expr.vector_count,
            **expr.tags,
        )
    return expr


def _rebuild_Reinterpret(self, expr_idx, expr: Reinterpret, stmt_idx, stmt, block, kids, results) -> Expression:
    new_operand = results[0]
    if new_operand != kids[0][1]:
        return Reinterpret(
            expr.idx, expr.from_bits, expr.from_type, expr.to_bits, expr.to_type, new_operand, **expr.tags
        )
    return expr


def _rebuild_ITE(self, expr_idx, expr: ITE, stmt_idx, stmt, block, kids, results) -> Expression:
    cond, iftrue, iffalse = results
    if cond != kids[0][1] or iftrue != kids[1][1] or iffalse != kids[2][1]:
        new_expr = expr.copy()
        new_expr.cond = cond
        new_expr.iftrue = iftrue
        new_expr.iffalse = iffalse
        return new_expr
    return expr


def _rebuild_Phi(self, expr_idx, expr: Phi, stmt_idx, stmt, block, kids, results) -> Expression:
    if not self._replace_phi_stmt:  # pylint:disable=protected-access
        # the read-only version: the vvars were walked, but they stay
        self._top(expr_idx, expr, stmt_idx, stmt, block)  # pylint:disable=protected-access
        return expr

    if any(result != old for (_, old), result in zip(kids, results)):
        # the vvars that are None were not walked
        new_vvars = {idx: result for (idx, _), result in zip(kids, results)}
        src_and_vvars = [(src, new_vvars.get(idx)) for idx, (src, _) in enumerate(expr.src_and_vvars)]
        assert all(vvar is None or isinstance(vvar, VirtualVariable) for _, vvar in src_and_vvars)
        return Phi(
            expr.idx,
            expr.bits,
            cast(list[tuple[tuple[int, int | None], VirtualVariable | None]], src_and_vvars),
            **expr.tags,
        )
    return expr


def _rebuild_DirtyExpression(self, expr_idx, expr: DirtyExpression, stmt_idx, stmt, block, kids, results) -> Expression:
    if any(result != old for (_, old), result in zip(kids, results)):
        # the operands are walked with index 0, a guard comes last with index 2
        has_guard = kids[-1][0] == 2
        return DirtyExpression(
            expr.idx,
            expr.callee,
            results[:-1] if has_guard else results,
            guard=results[-1] if has_guard else None,
            mfx=expr.mfx,
            maddr=expr.maddr,
            msize=expr.msize,
            bits=expr.bits,
            **expr.tags,
        )
    return expr


def _rebuild_VEXCCallExpression(
    self, expr_idx, expr: VEXCCallExpression, stmt_idx, stmt, block, kids, results
) -> Expression:
    if any(result is not old for (_, old), result in zip(kids, results)):
        new_expr = expr.copy()
        new_expr.operands = tuple(results)
        return new_expr
    return expr


def _rebuild_MultiStatementExpression(
    self, expr_idx, expr: MultiStatementExpression, stmt_idx, stmt, block, kids, results
) -> Expression:
    # the statements come first, the expression is last
    new_expr = results[-1]
    new_statements = results[:-1]
    changed = any(new is not kid[1] for kid, new in zip(kids, new_statements))
    changed |= new_expr != kids[-1][1]

    if changed:
        expr_ = expr.copy()
        expr_.expr = new_expr
        expr_.stmts = new_statements
        return expr_
    return expr


def _rebuild_Extract(self, expr_idx, expr: Extract, stmt_idx, stmt, block, kids, results) -> Expression:
    new_base, new_offset = results
    if new_base != kids[0][1] or new_offset != kids[1][1]:
        result = expr.copy()
        result.base = new_base
        result.offset = new_offset
        return result
    return expr


def _rebuild_Insert(self, expr_idx, expr: Insert, stmt_idx, stmt, block, kids, results) -> Expression:
    new_base, new_offset, new_value = results
    if new_base != kids[0][1] or new_offset != kids[1][1] or new_value != kids[2][1]:
        result = expr.copy()
        result.base = new_base
        result.offset = new_offset
        result.value = new_value
        return result
    return expr


def _replaced(kids, results) -> list | None:
    """
    Get the sub-nodes with those replaced that the walk gave another node for, or None if there is no such sub-node.
    """
    changed = False
    new = []
    for (_, old), result in zip(kids, results):
        if result is not None and result is not old:
            changed = True
            new.append(result)
        else:
            new.append(old)
    return new if changed else None


def _rebuild_RustEnum(self, expr_idx, expr: RustEnum, stmt_idx, stmt, block, kids, results) -> Expression:
    new_fields = _replaced(kids, results)
    if new_fields is not None:
        new_expr = expr.copy()
        new_expr.fields = tuple(new_fields)
        return new_expr
    return expr


def _rebuild_Struct(self, expr_idx, expr: Struct, stmt_idx, stmt, block, kids, results) -> Expression:
    new_fields = _replaced(kids, results)
    if new_fields is not None:
        new_expr = expr.copy()
        new_expr.fields = OrderedDict(zip(expr.fields, new_fields))
        return new_expr
    return expr


def _rebuild_Array(self, expr_idx, expr: Array, stmt_idx, stmt, block, kids, results) -> Expression:
    new_elements = _replaced(kids, results)
    if new_elements is not None:
        new_expr = expr.copy()
        new_expr.elements = tuple(new_elements)
        return new_expr
    return expr


def _rebuild_FunctionLikeMacro(
    self, expr_idx, expr: FunctionLikeMacro, stmt_idx, stmt, block, kids, results
) -> Expression:
    new_args = _replaced(kids, results)
    if new_args is not None:
        new_expr = expr.copy()
        new_expr.args = new_args
        return new_expr
    return expr


def _rebuild_nothing(self, expr_idx, expr, stmt_idx, stmt, block, kids, results) -> Expression:
    return expr


class AILBlockRewriter(AILBlockWalker[Expression, Statement, Block]):
    """
    Walks all statements and expressions of an AIL node, and rebuilds expressions, statements, or blocks if needed.

    If you need a pure walker without rebuilding, use AILBlockViewer instead.

    :ivar update_block: True if the block should be updated in place, False if a new block should be created and
                        returned as the result of walk().
    :ivar replace_phi_stmt: True if you want _handle_Phi be called and vvars potentially replaced; False otherwise.
                            Default to False because in the most majority cases you do not want vvars in a Phi
                            variable be replaced.
    """

    _default_plans: ClassVar[dict[type, tuple]] = {
        Assignment: (_children_assignment, _rebuild_Assignment, True),
        WeakAssignment: (_children_assignment, _rebuild_WeakAssignment, True),
        CAS: (_children_CAS, _rebuild_CAS, True),
        SideEffectStatement: (_children_SideEffectStatement_rewriter, _rebuild_SideEffectStatement, True),
        Store: (_children_Store, _rebuild_Store, True),
        Jump: (_children_Jump, _rebuild_Jump, True),
        ConditionalJump: (_children_ConditionalJump, _rebuild_ConditionalJump, True),
        Return: (_children_Return, _rebuild_Return, True),
        DirtyStatement: (_children_DirtyStatement, _rebuild_DirtyStatement, True),
        Load: (_children_Load, _rebuild_Load, True),
        Call: (_children_Call, _rebuild_Call, True),
        BinaryOp: (_children_BinaryOp, _rebuild_BinaryOp, True),
        UnaryOp: (_children_UnaryOp, _rebuild_UnaryOp, True),
        Convert: (_children_conversion, _rebuild_Convert, True),
        Reinterpret: (_children_conversion, _rebuild_Reinterpret, True),
        ITE: (_children_ITE, _rebuild_ITE, True),
        Tmp: (None, _TOP, False),
        Register: (None, _TOP, False),
        IRegister: (_children_IRegister, _rebuild_IRegister, True),
        Const: (None, _TOP, False),
        VirtualVariable: (None, _TOP, False),
        Phi: (_children_Phi, _rebuild_Phi, True),
        MultiStatementExpression: (_children_MultiStatementExpression, _rebuild_MultiStatementExpression, True),
        DirtyExpression: (_children_DirtyExpression_rewriter, _rebuild_DirtyExpression, True),
        VEXCCallExpression: (_children_operands, _rebuild_VEXCCallExpression, True),
        Extract: (_children_Extract, _rebuild_Extract, True),
        Insert: (_children_Insert, _rebuild_Insert, True),
        RustEnum: (_children_RustEnum, _rebuild_RustEnum, True),
        Struct: (_children_Struct, _rebuild_Struct, True),
        Array: (_children_Array, _rebuild_Array, True),
        FunctionLikeMacro: (_children_FunctionLikeMacro, _rebuild_FunctionLikeMacro, True),
        StringLiteral: (None, _rebuild_nothing, False),
        ComboRegister: (_children_ComboRegister, _rebuild_ComboRegister, True),
    }

    def __init__(
        self, stmt_handlers=None, expr_handlers=None, update_block: bool = True, replace_phi_stmt: bool = False
    ):
        super().__init__(stmt_handlers=stmt_handlers, expr_handlers=expr_handlers)
        self._update_block = update_block
        self._replace_phi_stmt = replace_phi_stmt

    def _top(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        return expr

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None) -> Statement:
        return stmt

    def _handle_block_end(self, stmt_results: list[Statement], block: Block) -> Block:
        if all(new is None or new is old for new, old in zip(stmt_results, block.statements)):
            return block
        statements = [new or old for new, old in zip(stmt_results, block.statements)]
        if not self._update_block:
            return block.copy(statements=statements)
        block.statements = statements
        return block

    def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        # When a handler replaces an expression, the new expression is walked as well, unless it is like the old one.
        # `_drive` does the same for the expressions that it dispatches itself.
        for _ in range(16):  # limit the number of iterations to avoid infinite loops
            result = AILBlockWalker._handle_expr(self, expr_idx, expr, stmt_idx, stmt, block)
            if result is expr:
                return expr
            if isinstance(result, Expression) and isinstance(expr, Expression) and result.likes(expr):
                return result
            expr = result
        return expr

    _handle_expr.inline_fixpoint = True  # type: ignore[attr-defined]


assert AILBlockRewriter._default_plans.keys() == AILBlockWalker._default_plans.keys()  # pylint:disable=protected-access
# AILBlockRewriter got its dispatch tables before its `_handle_expr` was marked
AILBlockRewriter.rebuild_default_handler_funcs()
