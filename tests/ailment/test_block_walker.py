from __future__ import annotations

import gc
import weakref
from collections import OrderedDict

from angr.ailment import AILBlockRewriter, AILBlockViewer, AILBlockWalker, Block
from angr.ailment.expression import (
    Array,
    BinaryOp,
    ComboRegister,
    Const,
    Expression,
    FunctionLikeMacro,
    Load,
    MultiStatementExpression,
    Register,
    RustEnum,
    Struct,
    Tmp,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, Statement, Store


class RecordingWalker(AILBlockWalker[None, None, list[str]]):
    """Record visited expression and statement class names."""

    def __init__(self):
        super().__init__()
        self.seen = []

    def _top(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        del expr_idx, stmt_idx, stmt, block
        kind = getattr(expr, "kind", None)
        self.seen.append(kind.name if kind is not None else type(expr).__name__)

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None):
        del stmt_idx, block
        kind = getattr(stmt, "kind", None)
        self.seen.append(kind.name if kind is not None else type(stmt).__name__)

    def _handle_block_end(self, stmt_results: list[None], block: Block):
        del stmt_results, block
        return self.seen


class ConstIncrementingRewriter(AILBlockRewriter):
    """Rewrite integer constants with value 1 to value 2."""

    def _handle_Const(self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.value == 1:
            return Const(expr.idx, 2, expr.bits, **expr.tags)
        return super()._handle_Const(expr_idx, expr, stmt_idx, stmt, block)


def test_block_walker_visits_rust_ail_expression_children():
    reg0 = Register(0, 16, 64)
    reg1 = Register(1, 24, 64)
    combo = ComboRegister(2, [reg0, reg1])
    struct = Struct(3, "Pair", OrderedDict([(0, combo)]), OrderedDict([("value", 0)]), 128)
    enum = RustEnum(4, "Ok", [struct], 128)
    array = Array(5, [enum], 128)
    macro = FunctionLikeMacro(6, "format", [array], bits=128)
    dst = VirtualVariable(7, 1, 128, VirtualVariableCategory.REGISTER, 16)
    block = Block(0x400000, 0, statements=[Assignment(8, dst, macro)])

    seen = RecordingWalker().walk(block)

    assert "FunctionLikeMacro" in seen
    assert "Array" in seen
    assert "RustEnum" in seen
    assert "Struct" in seen
    assert "ComboRegister" in seen
    assert seen.count("Register") == 2


def test_block_rewriter_rebuilds_rust_ail_expression_containers():
    old_const = Const(0, 1, 32)
    struct = Struct(1, "One", OrderedDict([(0, old_const)]), OrderedDict([("value", 0)]), 32)
    enum = RustEnum(2, "Some", [struct], 32)
    array = Array(3, [enum], 32)
    macro = FunctionLikeMacro(4, "dbg", [array], bits=32)
    dst = VirtualVariable(5, 2, 32, VirtualVariableCategory.REGISTER, 16)
    block = Block(0x400010, 0, statements=[Assignment(6, dst, macro)])

    new_block = ConstIncrementingRewriter(update_block=False).walk(block)
    old_stmt = block.statements[0]
    new_stmt = new_block.statements[0]
    assert isinstance(old_stmt, Assignment)
    assert isinstance(new_stmt, Assignment)

    new_macro = new_stmt.src
    assert isinstance(new_macro, FunctionLikeMacro)
    new_array = new_macro.args[0]
    assert isinstance(new_array, Array)
    new_enum = new_array.elements[0]
    assert isinstance(new_enum, RustEnum)
    new_struct = new_enum.fields[0]
    assert isinstance(new_struct, Struct)

    assert old_stmt.src.likes(macro)
    assert not new_macro.likes(macro)
    assert not new_array.likes(array)
    assert not new_enum.likes(enum)
    assert not new_struct.likes(struct)
    assert new_struct.fields[0].value == 2


def _add_block() -> Block:
    dst = VirtualVariable(3, 1, 32, VirtualVariableCategory.REGISTER, 16)
    src = BinaryOp(2, "Add", [Const(0, 1, 32), Const(1, 2, 32)])
    return Block(0x400020, 0, statements=[Assignment(4, dst, src)])


def test_block_walker_handler_overrides_keep_defaults():
    seen = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[Const] = lambda expr_idx, expr, stmt_idx, stmt, block: seen.append(expr.value)

    viewer.walk(_add_block())

    # the default BinaryOp handler still recurses into the operands
    assert seen == [1, 2]


def test_block_walker_handler_table_replaces_defaults():
    seen = []
    viewer = AILBlockViewer(expr_handlers={Const: lambda expr_idx, expr, stmt_idx, stmt, block: seen.append(expr)})

    viewer.walk(_add_block())

    # BinaryOp has no handler in the passed table, so its operands are not visited
    assert not seen


def test_block_walker_with_overrides_is_freed_without_gc():
    gc_enabled = gc.isenabled()
    gc.disable()
    try:
        viewer = AILBlockViewer()
        viewer.expr_handlers[Const] = lambda expr_idx, expr, stmt_idx, stmt, block: None
        viewer.walk(_add_block())
        ref = weakref.ref(viewer)
        del viewer
        assert ref() is None
    finally:
        if gc_enabled:
            gc.enable()


# far deeper than the recursion limit of the interpreter allows a recursive walk to go
_DEEP = 20000


def _deep_block(depth: int = _DEEP) -> Block:
    """A block with one assignment whose source nests `depth` expressions, with Const(1) at the bottom."""
    expr = Const(0, 1, 32)
    for i in range(depth):
        if i % 3 == 0:
            expr = Load(i, UnaryOp(i, "Not", expr), 4, "Iend_LE")
        else:
            expr = BinaryOp(i, "Add", [expr, Tmp(i, 0, 32)])
    dst = VirtualVariable(1, 1, 32, VirtualVariableCategory.REGISTER, 16)
    return Block(0x400030, 0, statements=[Assignment(2, dst, expr)])


def _deep_node_count(depth: int = _DEEP) -> int:
    loads = (depth + 2) // 3
    binops = depth - loads
    # each Load comes with a UnaryOp, each BinaryOp with a Tmp; plus the Const and the destination of the assignment
    return 2 * loads + 2 * binops + 2


def test_block_walker_walks_deeply_nested_expressions():
    block = _deep_block()

    seen = RecordingWalker().walk(block)
    assert len(seen) == _deep_node_count() + 1  # and the assignment
    # sub-expressions are done before the expression that holds them
    assert seen[0] == "VirtualVariable"
    assert seen[1] == "Const"
    assert seen[-2] == "BinaryOp"
    assert seen[-1] == "Assignment"


def test_block_viewer_walks_deeply_nested_expressions():
    tmps = []
    consts = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[Tmp] = lambda expr_idx, expr, stmt_idx, stmt, block: tmps.append(expr.idx)
    viewer.expr_handlers[Const] = lambda expr_idx, expr, stmt_idx, stmt, block: consts.append(expr.value)

    viewer.walk(_deep_block())

    assert consts == [1]
    # the first operand of a BinaryOp is walked before the second one, so the Tmps show up from the bottom to the top
    assert tmps == [i for i in range(_DEEP) if i % 3 != 0]


def test_block_rewriter_walks_deeply_nested_expressions():
    block = _deep_block()

    assert AILBlockRewriter(update_block=False).walk(block) is block

    class TopTmpRewriter(AILBlockRewriter):
        """Replaces the outermost Tmp with a Const."""

        def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
            if expr.idx == _DEEP - 1:
                return Const(expr.idx, 5, expr.bits)
            return expr

    new_block = TopTmpRewriter(update_block=False).walk(block)
    assert new_block is not block
    new_src = new_block.statements[0].src
    old_src = block.statements[0].src
    assert isinstance(new_src, BinaryOp)
    assert isinstance(new_src.operands[1], Const)
    assert new_src.operands[1].value == 5
    assert new_src.operands[0] == old_src.operands[0]
    assert isinstance(old_src.operands[1], Tmp)


def test_block_walker_generator_handlers_do_not_recurse():
    class BinaryOpCounter(AILBlockViewer):
        """Overrides a handler without starting a nested walk."""

        def __init__(self):
            super().__init__()
            self.binops = 0
            self.consts = 0

        def _handle_BinaryOp(
            self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
        ):
            self.binops += 1
            return (yield from self._iter_expr_default(expr_idx, expr, stmt_idx, stmt, block))

        def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
            # ask for the walk of a sub-expression directly
            yield (0, expr.addr, stmt_idx, stmt, block)

        def _handle_Const(self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None):
            self.consts += 1

    counter = BinaryOpCounter()
    counter.walk(_deep_block())
    assert counter.binops == _DEEP - (_DEEP + 2) // 3
    assert counter.consts == 1

    class Tagger(AILBlockRewriter):
        """Rewrites in generator handlers and uses the results of the walks that it asks for."""

        def _handle_BinaryOp(
            self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
        ):
            new_expr = yield from self._iter_expr_default(expr_idx, expr, stmt_idx, stmt, block)
            assert isinstance(new_expr, BinaryOp)
            return new_expr

        def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None):
            new_src = yield (1, stmt.src, stmt_idx, stmt, block)
            new_stmt = yield from self._iter_stmt_default(stmt_idx, stmt, block)
            return new_stmt, new_src

        def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
            if expr.idx == _DEEP - 1:
                return Const(expr.idx, 5, expr.bits)
            return expr

    block = _deep_block()
    stmt = block.statements[0]
    new_stmt, new_src = Tagger(update_block=False).walk_statement(stmt, block)
    assert isinstance(new_stmt, Assignment)
    assert new_stmt is not stmt
    assert new_stmt.src == new_src
    assert isinstance(new_src, BinaryOp)
    assert new_src.operands[1].value == 5


def test_block_walker_recursive_overrides_still_work():
    class Legacy(AILBlockRewriter):
        """Overrides handlers the classic way: by calling the base class and `_handle_expr`."""

        def __init__(self):
            super().__init__(update_block=False)
            self.seen = []

        def _handle_BinaryOp(
            self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
        ):
            self.seen.append("BinaryOp")
            return super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)

        def _handle_Store(self, stmt_idx: int, stmt: Store, block: Block | None):
            self.seen.append("Store")
            data = self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
            if data != stmt.data:
                return Store(stmt.idx, stmt.addr, data, stmt.size, stmt.endness, **stmt.tags)
            return stmt

        def _handle_Const(self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None):
            self.seen.append(expr.value)
            # the rewriter walks an expression that replaces another one, so 1 becomes 2 and then 3
            if expr.value < 3:
                return Const(expr.idx, expr.value + 1, expr.bits)
            return expr

    data = BinaryOp(2, "Add", [Const(0, 1, 32), Const(1, 3, 32)])
    block = Block(0x400040, 0, statements=[Store(4, Const(3, 0, 32), data, 4, "Iend_LE")])
    walker = Legacy()
    new_block = walker.walk(block)

    new_stmt = new_block.statements[0]
    assert isinstance(new_stmt, Store)
    assert [op.value for op in new_stmt.data.operands] == [3, 3]
    # the address is not walked by the overriding handler. The rebuilt BinaryOp is walked once more.
    assert walker.seen == ["Store", "BinaryOp", 1, 2, 3, 3, "BinaryOp", 3, 3]


def test_block_walker_walks_statements_in_expressions():
    inner_src = BinaryOp(2, "Add", [Const(0, 1, 32), Const(1, 1, 32)])
    inner_dst = VirtualVariable(3, 7, 32, VirtualVariableCategory.REGISTER, 16)
    inner = Assignment(4, inner_dst, inner_src)
    mse = MultiStatementExpression(6, [inner], VirtualVariable(5, 7, 32, VirtualVariableCategory.REGISTER, 16))
    dst = VirtualVariable(7, 8, 32, VirtualVariableCategory.REGISTER, 16)
    block = Block(0x400050, 0, statements=[Assignment(8, dst, mse)])

    assert RecordingWalker().walk(block) == [
        "VirtualVariable",
        "VirtualVariable",
        "Const",
        "Const",
        "BinaryOp",
        "Assignment",
        "VirtualVariable",
        "MultiStatementExpression",
        "Assignment",
    ]

    new_block = ConstIncrementingRewriter(update_block=False).walk(block)
    new_mse = new_block.statements[0].src
    assert isinstance(new_mse, MultiStatementExpression)
    assert [op.value for op in new_mse.stmts[0].src.operands] == [2, 2]
    assert [op.value for op in inner_src.operands] == [1, 1]
