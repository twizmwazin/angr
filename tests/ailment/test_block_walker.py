from __future__ import annotations

import gc
import weakref
from collections import OrderedDict

from angr.ailment import AILBlockRewriter, AILBlockViewer, AILBlockWalker, Block
from angr.ailment.expression import (
    Array,
    BinaryOp,
    BinaryOpKind,
    ComboRegister,
    Const,
    Expression,
    FunctionLikeMacro,
    Register,
    RustEnum,
    Struct,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, IncompleteSwitchCaseHeadStatement, Statement
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from angr.code_location import AILCodeLocation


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


def _switch_head() -> tuple[VirtualVariable, Statement]:
    vvar = VirtualVariable(0, 7, 32, VirtualVariableCategory.REGISTER, 16)
    switch_variable = BinaryOp(2, BinaryOpKind.Add, [vvar, Const(1, 1, 32)], False, bits=32)
    return vvar, IncompleteSwitchCaseHeadStatement(3, switch_variable, [], ins_addr=0x400020)


def test_block_viewer_visits_the_variable_of_a_switch_head():
    vvar, head = _switch_head()
    seen = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[VirtualVariable] = lambda expr_idx, expr, stmt_idx, stmt, block: seen.append(expr)
    viewer.walk(Block(0x400020, 0, statements=[head]))
    assert seen == [vvar]

    assert "VirtualVariable" in RecordingWalker().walk(Block(0x400020, 0, statements=[head]))


def test_block_rewriter_rebuilds_a_switch_head():
    _, head = _switch_head()
    new_block = ConstIncrementingRewriter(update_block=False).walk(Block(0x400020, 0, statements=[head]))
    new_head = new_block.statements[0]
    assert isinstance(new_head, IncompleteSwitchCaseHeadStatement)
    assert new_head.switch_variable.operands[1].value == 2
    assert new_head.case_addrs == [] and new_head.tags["ins_addr"] == 0x400020
    assert head.switch_variable.operands[1].value == 1


def test_replacing_the_variable_of_a_switch_head():
    vvar, head = _switch_head()
    load_like = BinaryOp(11, BinaryOpKind.Mul, [Register(10, 16, 32), Const(12, 4, 32)], False, bits=32)

    replaced, new_head = head.replace(vvar, load_like)
    assert replaced
    assert new_head.switch_variable.operands[0].likes(load_like)
    # the depth of a switch head follows its variable
    assert head.depth == 2 and new_head.depth == 3
    assert head.replace(Register(13, 24, 32), load_like) == (False, head)

    # the propagator replaces expressions through replace_and_build
    block = Block(0x400020, 0, statements=[head])
    loc = AILCodeLocation(0x400020, 0, 0)
    changed, new_block = BlockSimplifier.replace_and_build(block, {loc: {vvar: load_like}}, Manager())
    assert changed
    assert new_block.statements[0].switch_variable.operands[0].likes(load_like)

    # the depth limit applies to a switch head
    deep = BinaryOp(14, BinaryOpKind.Add, [load_like, Const(15, 8, 32)], False, bits=32)
    rejections = []
    changed, _ = BlockSimplifier.replace_and_build(
        block, {loc: {vvar: deep}}, Manager(), max_expr_depth=3, limit_rejections=rejections
    )
    assert not changed and rejections == [(loc, vvar)]


def _add_block() -> Block:
    dst = VirtualVariable(3, 1, 32, VirtualVariableCategory.REGISTER, 16)
    src = BinaryOp(2, BinaryOpKind.Add, [Const(0, 1, 32), Const(1, 2, 32)])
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


def test_block_rewriter_does_not_rewalk_rebuilt_subtrees():
    """A default handler rebuilds a node from children that were already rewritten to a fixed point, so its result
    must not be walked again: doing so at every level visits a leaf once more for each rebuilt ancestor."""
    calls = 0

    class CountingRewriter(ConstIncrementingRewriter):
        def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block):
            nonlocal calls
            calls += 1
            return super()._handle_Const(expr_idx, expr, stmt_idx, stmt, block)

    depth = 10
    expr: Expression = Const(0, 1, 32)
    for i in range(depth):
        expr = UnaryOp(i + 1, UnaryOpKind.Neg, expr, bits=32)
    dst = VirtualVariable(depth + 1, 2, 32, VirtualVariableCategory.REGISTER, 16)
    block = Block(0x400040, 0, statements=[Assignment(depth + 2, dst, expr)])

    new_block = CountingRewriter(update_block=False).walk(block)

    new_expr = new_block.statements[0].src
    for _ in range(depth):
        assert isinstance(new_expr, UnaryOp)
        new_expr = new_expr.operand
    assert isinstance(new_expr, Const)
    assert new_expr.value == 2
    # once to rewrite the constant, once more to see that its replacement is a fixed point
    assert calls == 2


def test_block_rewriter_still_iterates_overridden_handlers_to_a_fixed_point():
    class Halving(AILBlockRewriter):
        def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block):
            if expr.value > 1:
                return Const(expr.idx, expr.value // 2, expr.bits, **expr.tags)
            return expr

    dst = VirtualVariable(1, 2, 32, VirtualVariableCategory.REGISTER, 16)
    src = UnaryOp(3, UnaryOpKind.Neg, Const(0, 8, 32), bits=32)
    block = Block(0x400050, 0, statements=[Assignment(2, dst, src)])

    new_block = Halving(update_block=False).walk(block)

    assert new_block.statements[0].src.operand.value == 1
