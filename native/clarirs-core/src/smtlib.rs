use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use crate::prelude::*;

/// Converts an FPRM rounding mode to its SMT-LIB 2.6 identifier.
fn fprm_to_smtlib(fprm: &FPRM) -> &'static str {
    match fprm {
        FPRM::NearestTiesToEven => "RNE",
        FPRM::NearestTiesToAway => "RNA",
        FPRM::TowardPositive => "RTP",
        FPRM::TowardNegative => "RTN",
        FPRM::TowardZero => "RTZ",
    }
}

/// SMT-LIB 2.6 reserved words (section 3.1), which must be quoted.
const RESERVED_WORDS: &[&str] = &[
    "!",
    "_",
    "as",
    "BINARY",
    "DECIMAL",
    "exists",
    "HEXADECIMAL",
    "forall",
    "let",
    "match",
    "NUMERAL",
    "par",
    "STRING",
    "assert",
    "check-sat",
    "check-sat-assuming",
    "declare-const",
    "declare-datatype",
    "declare-datatypes",
    "declare-fun",
    "declare-sort",
    "define-fun",
    "define-fun-rec",
    "define-funs-rec",
    "define-sort",
    "echo",
    "exit",
    "get-assertions",
    "get-assignment",
    "get-info",
    "get-model",
    "get-option",
    "get-proof",
    "get-unsat-assumptions",
    "get-unsat-core",
    "get-value",
    "pop",
    "push",
    "reset",
    "reset-assertions",
    "set-info",
    "set-logic",
    "set-option",
];

/// Renders a variable name as an SMT-LIB symbol.
///
/// Names outside the simple-symbol grammar, reserved words, and names starting
/// with the solver-reserved `@` or `.` are quoted. SMT-LIB has no way to write
/// `|` or `\` in a symbol, so they are escaped the way z3 prints them.
fn smtlib_symbol(name: &str) -> String {
    fn is_simple_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || "~!@$%^&*_-+=<>.?/".contains(c)
    }
    let starts_ok = name
        .chars()
        .next()
        .is_some_and(|c| !c.is_ascii_digit() && c != '@' && c != '.');
    if starts_ok && name.chars().all(is_simple_char) && !RESERVED_WORDS.contains(&name) {
        name.to_string()
    } else {
        format!("|{}|", name.replace('\\', "\\\\").replace('|', "\\|"))
    }
}

/// Renders an SMT-LIB 2.6 string literal: `"` is doubled, and `\` and characters
/// outside printable ASCII become `\u{...}` escapes.
fn smtlib_string_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\"\""),
            '\\' => out.push_str("\\u{5c}"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
        }
    }
    out.push('"');
    out
}

/// Renders a single node to SMT-LIB given its already-rendered children. A
/// single match over the unified op enum replaces the previous per-sort
/// functions.
fn to_smtlib_op(ast: &AstRef<'_>, children: &[String]) -> String {
    match ast.op() {
        // Booleans
        AstOp::BoolS(s) => smtlib_symbol(s.as_str()),
        AstOp::BoolV(b) => b.to_string(),
        AstOp::Eq(..) => format!("(= {} {})", children[0], children[1]),
        AstOp::Neq(..) => format!("(distinct {} {})", children[0], children[1]),
        AstOp::ULT(..) => format!("(bvult {} {})", children[0], children[1]),
        AstOp::ULE(..) => format!("(bvule {} {})", children[0], children[1]),
        AstOp::UGT(..) => format!("(bvugt {} {})", children[0], children[1]),
        AstOp::UGE(..) => format!("(bvuge {} {})", children[0], children[1]),
        AstOp::SLT(..) => format!("(bvslt {} {})", children[0], children[1]),
        AstOp::SLE(..) => format!("(bvsle {} {})", children[0], children[1]),
        AstOp::SGT(..) => format!("(bvsgt {} {})", children[0], children[1]),
        AstOp::SGE(..) => format!("(bvsge {} {})", children[0], children[1]),
        AstOp::FpEq(..) => format!("(fp.eq {} {})", children[0], children[1]),
        AstOp::FpLt(..) => format!("(fp.lt {} {})", children[0], children[1]),
        AstOp::FpLeq(..) => format!("(fp.leq {} {})", children[0], children[1]),
        AstOp::FpGt(..) => format!("(fp.gt {} {})", children[0], children[1]),
        AstOp::FpGeq(..) => format!("(fp.geq {} {})", children[0], children[1]),
        AstOp::FpIsNan(..) => format!("(fp.isNaN {})", children[0]),
        AstOp::FpIsInf(..) => format!("(fp.isInfinite {})", children[0]),
        AstOp::StrContains(..) => format!("(str.contains {} {})", children[0], children[1]),
        AstOp::StrPrefixOf(..) => format!("(str.prefixof {} {})", children[0], children[1]),
        AstOp::StrSuffixOf(..) => format!("(str.suffixof {} {})", children[0], children[1]),
        AstOp::StrIsDigit(..) => format!("(str.is_digit {})", children[0]),

        // Polymorphic
        AstOp::Not(..) if ast.ast_type().is_bool() => format!("(not {})", children[0]),
        AstOp::Not(..) => format!("(bvnot {})", children[0]),
        AstOp::ITE(..) => format!("(ite {} {} {})", children[0], children[1], children[2]),
        AstOp::And(..) if ast.ast_type().is_bool() => format!("(and {})", children.join(" ")),
        AstOp::Or(..) if ast.ast_type().is_bool() => format!("(or {})", children.join(" ")),
        AstOp::And(..) => format!(
            "(bvand{})",
            children
                .iter()
                .fold(String::new(), |acc, c| format!("{acc} {c}"))
        ),
        AstOp::Or(..) => format!(
            "(bvor{})",
            children
                .iter()
                .fold(String::new(), |acc, c| format!("{acc} {c}"))
        ),

        // Bitvectors
        AstOp::BVS(s, _) => smtlib_symbol(s.as_str()),
        AstOp::BVV(bit_vec) => format!("(_ bv{} {})", bit_vec.to_biguint(), bit_vec.len()),
        AstOp::Xor(..) if ast.ast_type().is_bool() => format!("(xor {})", children.join(" ")),
        AstOp::Xor(..) => format!(
            "(bvxor{})",
            children
                .iter()
                .fold(String::new(), |acc, c| format!("{acc} {c}"))
        ),
        AstOp::Neg(..) => format!("(bvneg {})", children[0]),
        AstOp::Add(..) => format!(
            "(bvadd{})",
            children
                .iter()
                .fold(String::new(), |acc, c| format!("{acc} {c}"))
        ),
        AstOp::Sub(..) => format!("(bvsub {} {})", children[0], children[1]),
        AstOp::Mul(..) => format!(
            "(bvmul{})",
            children
                .iter()
                .fold(String::new(), |acc, c| format!("{acc} {c}"))
        ),
        AstOp::UDiv(..) => format!("(bvudiv {} {})", children[0], children[1]),
        AstOp::SDiv(..) => format!("(bvsdiv {} {})", children[0], children[1]),
        AstOp::URem(..) => format!("(bvurem {} {})", children[0], children[1]),
        AstOp::SRem(..) => format!("(bvsrem {} {})", children[0], children[1]),
        AstOp::ShL(..) => format!("(bvshl {} {})", children[0], children[1]),
        AstOp::LShR(..) => format!("(bvlshr {} {})", children[0], children[1]),
        AstOp::AShR(..) => format!("(bvashr {} {})", children[0], children[1]),
        AstOp::RotateLeft(..) => format!("(ext_rotate_left {} {})", children[0], children[1]),
        AstOp::RotateRight(..) => format!("(ext_rotate_right {} {})", children[0], children[1]),
        AstOp::ZeroExt(_, size) => format!("((_ zero_extend {}) {})", size, children[0]),
        AstOp::SignExt(_, size) => format!("((_ sign_extend {}) {})", size, children[0]),
        AstOp::Extract(_, high, low) => format!("((_ extract {} {}) {})", high, low, children[0]),
        AstOp::Concat(..) => format!("(concat {})", children.join(" ")),
        AstOp::ByteReverse(..) => format!("(bvreverse {})", children[0]),
        AstOp::FpToIEEEBV(..) => format!("(fp.to_ieee_bv {})", children[0]),
        AstOp::FpToUBV(_, size, fprm) => format!(
            "((_ fp.to_ubv {}) {} {})",
            size,
            fprm_to_smtlib(fprm),
            children[0]
        ),
        AstOp::FpToSBV(_, size, fprm) => format!(
            "((_ fp.to_sbv {}) {} {})",
            size,
            fprm_to_smtlib(fprm),
            children[0]
        ),
        AstOp::StrLen(..) => format!("(str.len {})", children[0]),
        AstOp::StrIndexOf(..) => format!(
            "(str.indexof {} {} {})",
            children[0], children[1], children[2]
        ),
        AstOp::StrToBV(..) => format!("(str.to_bv {})", children[0]),
        AstOp::Union(..) => format!("(vsaunion {})", children.join(" ")),
        AstOp::Intersection(..) => format!("(vsaintersection {})", children.join(" ")),
        AstOp::Widen(..) => format!("(vsawiden {} {})", children[0], children[1]),

        // Floats
        AstOp::FPS(s, _) => smtlib_symbol(s.as_str()),
        AstOp::FPV(float) => {
            let sign = if float.sign() { "#b1" } else { "#b0" };
            let exp = float.exponent();
            let sig = float.mantissa();
            let exp_str = format!("{:0>width$b}", exp.to_biguint(), width = exp.len() as usize);
            let sig_str = format!("{:0>width$b}", sig.to_biguint(), width = sig.len() as usize);
            format!("(fp {sign} #b{exp_str} #b{sig_str})")
        }
        AstOp::FpFP(..) => format!("(fp {} {} {})", children[0], children[1], children[2]),
        AstOp::FpNeg(..) => format!("(fp.neg {})", children[0]),
        AstOp::FpAbs(..) => format!("(fp.abs {})", children[0]),
        AstOp::FpAdd(_, _, fprm) => format!(
            "(fp.add {} {} {})",
            fprm_to_smtlib(fprm),
            children[0],
            children[1]
        ),
        AstOp::FpSub(_, _, fprm) => format!(
            "(fp.sub {} {} {})",
            fprm_to_smtlib(fprm),
            children[0],
            children[1]
        ),
        AstOp::FpMul(_, _, fprm) => format!(
            "(fp.mul {} {} {})",
            fprm_to_smtlib(fprm),
            children[0],
            children[1]
        ),
        AstOp::FpDiv(_, _, fprm) => format!(
            "(fp.div {} {} {})",
            fprm_to_smtlib(fprm),
            children[0],
            children[1]
        ),
        AstOp::FpSqrt(_, fprm) => format!("(fp.sqrt {} {})", fprm_to_smtlib(fprm), children[0]),
        AstOp::FpMin(..) => format!("(fp.min {} {})", children[0], children[1]),
        AstOp::FpMax(..) => format!("(fp.max {} {})", children[0], children[1]),
        AstOp::FpFma(.., fprm) => format!(
            "(fp.fma {} {} {} {})",
            fprm_to_smtlib(fprm),
            children[0],
            children[1],
            children[2]
        ),
        AstOp::FpRoundToIntegral(_, fprm) => format!(
            "(fp.roundToIntegral {} {})",
            fprm_to_smtlib(fprm),
            children[0]
        ),
        AstOp::FpToFp(_, fsort, fprm) => format!(
            "((_ to_fp {} {}) {} {})",
            fsort.exponent,
            fsort.mantissa + 1,
            fprm_to_smtlib(fprm),
            children[0]
        ),
        AstOp::BvToFp(_, fsort) => format!(
            "((_ to_fp {} {}) {})",
            fsort.exponent,
            fsort.mantissa + 1,
            children[0]
        ),
        AstOp::BvToFpSigned(_, fsort, fprm) => format!(
            "((_ to_fp {} {}) {} {})",
            fsort.exponent,
            fsort.mantissa + 1,
            fprm_to_smtlib(fprm),
            children[0]
        ),
        AstOp::BvToFpUnsigned(_, fsort, fprm) => format!(
            "((_ to_fp_unsigned {} {}) {} {})",
            fsort.exponent,
            fsort.mantissa + 1,
            fprm_to_smtlib(fprm),
            children[0]
        ),

        // Strings
        AstOp::StringS(s) => smtlib_symbol(s.as_str()),
        AstOp::StringV(s) => smtlib_string_literal(s),
        AstOp::StrConcat(..) => format!("(str.++ {})", children.join(" ")),
        AstOp::StrSubstr(..) => format!(
            "(str.substr {} {} {})",
            children[0], children[1], children[2]
        ),
        AstOp::StrReplace(..) => format!(
            "(str.replace {} {} {})",
            children[0], children[1], children[2]
        ),
        AstOp::BVToStr(..) => format!("(str.from_bv {})", children[0]),
    }
}

/// Depth-limited SMT-LIB rendering. When `remaining_depth` reaches 0,
/// children are replaced with `...` instead of being recursed into.
fn to_smtlib_limited(ast: &AstRef<'_>, remaining_depth: usize) -> String {
    let children: Vec<String> = if remaining_depth == 0 {
        // At depth limit: replace every child with "..."
        (0..ast.child_iter().len())
            .map(|_| "...".to_string())
            .collect()
    } else {
        ast.child_iter()
            .map(|child| to_smtlib_limited(child, remaining_depth - 1))
            .collect()
    };
    to_smtlib_op(ast, &children)
}

/// Name of a symbolic leaf, or `None` when `ast` is not a variable.
fn symbol_name<'a>(ast: &'a AstRef<'_>) -> Option<&'a str> {
    match ast.op() {
        AstOp::BoolS(s) | AstOp::BVS(s, _) | AstOp::FPS(s, _) | AstOp::StringS(s) => {
            Some(s.as_str())
        }
        _ => None,
    }
}

/// Picks a prefix for `let`-bound names such that `<prefix><number>` cannot be
/// one of `symbols`. Starts from z3's `a!` and appends `!` until it is free.
fn let_prefix(symbols: &HashSet<&str>) -> String {
    let mut prefix = String::from("a!");
    while symbols.iter().any(|name| {
        name.strip_prefix(prefix.as_str())
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    }) {
        prefix.push('!');
    }
    prefix
}

/// Renders a whole AST to SMT-LIB, treating it as the DAG it is: every
/// non-leaf node that is referenced more than once is rendered once, bound to
/// a name by a `let`, and referred to by that name everywhere else. The output
/// is therefore linear in the number of distinct nodes rather than in the size
/// of the unfolded tree.
///
/// All bindings are hoisted to the top of the term, which is sound because
/// clarirs has no binders. SMT-LIB's `let` binds in parallel, so bindings are
/// grouped into nested `let`s by dependency: a binding is placed in the
/// outermost `let` that is inside all the bindings it refers to.
fn to_smtlib_dag(root: &AstRef<'_>) -> String {
    // Pass 1: iterative DFS computing a post-order of the distinct nodes
    // (children before parents) and how many times each is referenced.
    let mut refs: HashMap<u64, usize> = HashMap::new();
    let mut seen: HashSet<u64> = HashSet::from([root.hash()]);
    let mut order: Vec<&AstRef<'_>> = Vec::new();
    let mut stack = vec![(root, root.child_iter())];
    while let Some((node, children)) = stack.last_mut() {
        if let Some(child) = children.next() {
            *refs.entry(child.hash()).or_insert(0) += 1;
            if seen.insert(child.hash()) {
                stack.push((child, child.child_iter()));
            }
        } else {
            order.push(node);
            stack.pop();
        }
    }
    drop(seen);

    let is_bound = |node: &AstRef<'_>| {
        refs.get(&node.hash()).is_some_and(|&n| n > 1) && node.child_iter().len() > 0
    };

    // Pass 2: assign each bound node to a `let` group. `avail` is the number of
    // enclosing `let` groups a node's rendering needs to be inside of; a bound
    // node goes in the group at that index, and its name needs one more.
    let mut avail: HashMap<u64, usize> = HashMap::with_capacity(order.len());
    let mut groups: Vec<Vec<u64>> = Vec::new();
    for node in &order {
        let mut level = node
            .child_iter()
            .map(|child| avail[&child.hash()])
            .max()
            .unwrap_or(0);
        if is_bound(node) {
            if groups.len() <= level {
                groups.resize_with(level + 1, Vec::new);
            }
            groups[level].push(node.hash());
            level += 1;
        }
        avail.insert(node.hash(), level);
    }
    drop(avail);

    // Number the bindings in the order they are printed.
    let mut names: HashMap<u64, String> = HashMap::new();
    if !groups.is_empty() {
        let symbols: HashSet<&str> = order.iter().filter_map(|node| symbol_name(node)).collect();
        let prefix = let_prefix(&symbols);
        for hash in groups.iter().flatten() {
            names.insert(*hash, format!("{prefix}{}", names.len() + 1));
        }
    }

    // Pass 3: render bottom-up. `rendered` holds the text by which a node is
    // referred to by its parents: its name when bound, its full text otherwise.
    let mut rendered: HashMap<u64, String> = HashMap::new();
    let mut definitions: HashMap<u64, String> = HashMap::with_capacity(names.len());
    let mut body = String::new();
    for node in &order {
        let children: Vec<String> = node
            .child_iter()
            .map(|child| {
                let hash = child.hash();
                if refs[&hash] > 1 {
                    rendered[&hash].clone()
                } else {
                    rendered.remove(&hash).expect("children are rendered first")
                }
            })
            .collect();
        let text = to_smtlib_op(node, &children);
        let hash = node.hash();
        if let Some(name) = names.get(&hash) {
            definitions.insert(hash, text);
            rendered.insert(hash, name.clone());
        } else if hash == root.hash() {
            body = text;
        } else {
            rendered.insert(hash, text);
        }
    }

    let mut out = String::new();
    for group in &groups {
        out.push_str("(let (");
        for (i, hash) in group.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&format!("({} {})", names[hash], definitions[hash]));
        }
        out.push_str(") ");
    }
    out.push_str(&body);
    out.push_str(&")".repeat(groups.len()));
    out
}

impl<'c> AstNode<'c> {
    /// Converts the AST to an SMT-LIB 2.6 string representation.
    ///
    /// Sub-expressions that occur more than once are bound with `let` and
    /// rendered a single time, so the output stays proportional to the number
    /// of distinct nodes even for heavily shared DAGs. Bound names are `a!1`,
    /// `a!2`, ... (with extra `!`s if a variable already uses such a name).
    pub fn to_smtlib(self: &Arc<Self>) -> String {
        to_smtlib_dag(self)
    }

    /// Returns a depth-limited SMT-LIB representation. Children beyond
    /// `max_depth` levels are replaced with `...`. This is a plain tree
    /// rendering: shared sub-expressions are not `let`-bound.
    pub fn to_smtlib_shallow(self: &Arc<Self>, max_depth: usize) -> String {
        to_smtlib_limited(self, max_depth)
    }
}

/// SMT-LIB `(name, sort)` declaration pair for a symbolic leaf, or `None` when
/// `ast` is not a variable.
fn var_declaration(ast: &AstRef<'_>) -> Option<(String, String)> {
    match ast.op() {
        AstOp::BoolS(s) => Some((smtlib_symbol(s.as_str()), "Bool".to_string())),
        AstOp::BVS(s, width) => Some((smtlib_symbol(s.as_str()), format!("(_ BitVec {width})"))),
        // SMT-LIB's FloatingPoint significand width counts the implicit hidden
        // bit, which clarirs' FSort::mantissa does not.
        AstOp::FPS(s, sort) => Some((
            smtlib_symbol(s.as_str()),
            format!("(_ FloatingPoint {} {})", sort.exponent, sort.mantissa + 1),
        )),
        AstOp::StringS(s) => Some((smtlib_symbol(s.as_str()), "String".to_string())),
        _ => None,
    }
}

/// Renders a full SMT-LIB 2 benchmark for a set of assertions: a two-line
/// header, one `(declare-fun ...)` per distinct free variable, one
/// `(assert ...)` per constraint, and a trailing `(check-sat)`.
///
/// The framing mirrors z3's `Solver.to_smt2()` (two header lines, and a
/// `(check-sat)` + trailing newline footer) so consumers that slice the output
/// line-wise keep working across the migration.
pub fn constraints_to_smtlib(constraints: &[AstRef<'_>]) -> Result<String, ClarirsError> {
    use crate::algorithms::collect_vars::collect_vars;
    use std::collections::BTreeMap;

    // Declare each variable once, even when shared across constraints. BTreeMap
    // keeps declarations in a stable (name-sorted) order.
    let mut decls: BTreeMap<String, String> = BTreeMap::new();
    for constraint in constraints {
        for var in collect_vars(constraint)? {
            if let Some((name, sort)) = var_declaration(&var) {
                decls.insert(name, sort);
            }
        }
    }

    let mut out = String::from("; benchmark generated from clarirs\n(set-info :status unknown)\n");
    for (name, sort) in &decls {
        out.push_str(&format!("(declare-fun {name} () {sort})\n"));
    }
    for constraint in constraints {
        out.push_str(&format!("(assert {})\n", constraint.to_smtlib()));
    }
    out.push_str("(check-sat)\n");
    Ok(out)
}

impl fmt::Display for SmtLibDisplay<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.to_smtlib())
    }
}

/// Wrapper to display an AST as SMT-LIB via `fmt::Display`.
///
/// # Example
/// ```ignore
/// use clarirs_core::smtlib::SmtLibDisplay;
/// let ast = ctx.bvs("x", 64).unwrap();
/// println!("{}", SmtLibDisplay(&ast));
/// ```
pub struct SmtLibDisplay<'a, 'c>(pub &'a AstRef<'c>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fp_conversion_significand_widths() {
        let ctx = Context::new();
        let fp = ctx.fps("fp", FSort::f64()).unwrap();
        let rm = FPRM::NearestTiesToEven;
        for (sort, exponent, significand, width) in
            [(FSort::f32(), 8, 24, 32), (FSort::f64(), 11, 53, 64)]
        {
            let bv = ctx.bvs("bv", width).unwrap();
            assert_eq!(
                ctx.fp_to_fp(&fp, sort, rm).unwrap().to_smtlib(),
                format!("((_ to_fp {exponent} {significand}) RNE fp)")
            );
            assert_eq!(
                ctx.bv_to_fp(&bv, sort).unwrap().to_smtlib(),
                format!("((_ to_fp {exponent} {significand}) bv)")
            );
            assert_eq!(
                ctx.bv_to_fp_signed(&bv, sort, rm).unwrap().to_smtlib(),
                format!("((_ to_fp {exponent} {significand}) RNE bv)")
            );
            assert_eq!(
                ctx.bv_to_fp_unsigned(&bv, sort, rm).unwrap().to_smtlib(),
                format!("((_ to_fp_unsigned {exponent} {significand}) RNE bv)")
            );
        }
    }

    #[test]
    fn test_bool_value() {
        let ctx = Context::new();
        let t = ctx.true_().unwrap();
        let f = ctx.false_().unwrap();
        assert_eq!(t.to_smtlib(), "true");
        assert_eq!(f.to_smtlib(), "false");
    }

    #[test]
    fn test_bool_ops() {
        let ctx = Context::new();
        let a = ctx.bools("a").unwrap();
        let b = ctx.bools("b").unwrap();

        let not_a = ctx.not(&a).unwrap();
        assert_eq!(not_a.to_smtlib(), "(not a)");

        let and = ctx.and([a.clone(), b.clone()]).unwrap();
        assert_eq!(and.to_smtlib(), "(and a b)");

        let or = ctx.or([a.clone(), b.clone()]).unwrap();
        assert_eq!(or.to_smtlib(), "(or a b)");
    }

    #[test]
    fn test_bv_symbol_and_value() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 32).unwrap();
        assert_eq!(x.to_smtlib(), "x");

        let v = ctx.bvv(BitVec::from((42, 64))).unwrap();
        assert_eq!(v.to_smtlib(), "(_ bv42 64)");
    }

    #[test]
    fn test_bv_arithmetic() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();

        let add = ctx.add(&x, &y).unwrap();
        assert_eq!(add.to_smtlib(), "(bvadd x y)");

        let sub = ctx.sub(&x, &y).unwrap();
        assert_eq!(sub.to_smtlib(), "(bvsub x y)");
    }

    #[test]
    fn test_bv_comparisons() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();

        let ult = ctx.ult(&x, &y).unwrap();
        assert_eq!(ult.to_smtlib(), "(bvult x y)");

        let sge = ctx.sge(&x, &y).unwrap();
        assert_eq!(sge.to_smtlib(), "(bvsge x y)");
    }

    #[test]
    fn test_neq_uses_distinct() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();

        let neq = ctx.neq(&x, &y).unwrap();
        assert_eq!(neq.to_smtlib(), "(distinct x y)");
    }

    #[test]
    fn test_extract_and_extend() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 32).unwrap();

        let ext = ctx.extract(&x, 15, 8).unwrap();
        assert_eq!(ext.to_smtlib(), "((_ extract 15 8) x)");

        let zext = ctx.zero_ext(&x, 32).unwrap();
        assert_eq!(zext.to_smtlib(), "((_ zero_extend 32) x)");

        let sext = ctx.sign_ext(&x, 32).unwrap();
        assert_eq!(sext.to_smtlib(), "((_ sign_extend 32) x)");
    }

    #[test]
    fn test_ite() {
        let ctx = Context::new();
        let cond = ctx.bools("c").unwrap();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();

        let ite = ctx.ite(&cond, &x, &y).unwrap();
        assert_eq!(ite.to_smtlib(), "(ite c x y)");
    }

    #[test]
    fn test_string_value() {
        let ctx = Context::new();
        let s = ctx.stringv("hello").unwrap();
        assert_eq!(s.to_smtlib(), "\"hello\"");
    }

    #[test]
    fn test_string_value_with_quotes() {
        let ctx = Context::new();
        let s = ctx.stringv("say \"hi\"").unwrap();
        assert_eq!(s.to_smtlib(), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn test_string_value_escapes() {
        let ctx = Context::new();
        for (value, expected) in [
            ("", "\"\""),
            ("back\\slash", "\"back\\u{5c}slash\""),
            ("\\u{41}", "\"\\u{5c}u{41}\""),
            ("tab\tnl\n", "\"tab\\u{9}nl\\u{a}\""),
            ("nul\0", "\"nul\\u{0}\""),
            ("del\x7f", "\"del\\u{7f}\""),
            ("caf\u{e9}", "\"caf\\u{e9}\""),
            ("\u{1f600}", "\"\\u{1f600}\""),
            ("printable ~!@#$%^&*()|'`", "\"printable ~!@#$%^&*()|'`\""),
        ] {
            assert_eq!(ctx.stringv(value).unwrap().to_smtlib(), expected);
        }
    }

    #[test]
    fn test_smtlib_display_wrapper() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let displayed = format!("{}", SmtLibDisplay(&x));
        assert_eq!(displayed, "x");
    }

    #[test]
    fn test_constraints_to_smtlib_benchmark() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 8).unwrap();
        let y = ctx.bvs("y", 8).unwrap();
        let c0 = ctx.eq_(&x, ctx.bvv(BitVec::from((5, 8))).unwrap()).unwrap();
        let c1 = ctx.ult(&x, &y).unwrap();

        let smt = constraints_to_smtlib(&[c0, c1]).unwrap();
        let lines: Vec<&str> = smt.split('\n').collect();

        // Two header lines and a (check-sat) + trailing-empty footer, matching
        // z3's to_smt2() framing that downstream slicing relies on.
        assert_eq!(lines[0], "; benchmark generated from clarirs");
        assert_eq!(lines[1], "(set-info :status unknown)");
        assert_eq!(lines[lines.len() - 2], "(check-sat)");
        assert_eq!(lines[lines.len() - 1], "");

        // Both variables declared exactly once, in sorted order.
        assert_eq!(lines[2], "(declare-fun x () (_ BitVec 8))");
        assert_eq!(lines[3], "(declare-fun y () (_ BitVec 8))");
        // One assert per constraint.
        assert!(smt.contains("(assert (= x (_ bv5 8)))"));
        assert!(smt.contains("(assert (bvult x y))"));
    }

    #[test]
    fn test_constraints_to_smtlib_empty() {
        let smt = constraints_to_smtlib(&[]).unwrap();
        assert_eq!(
            smt,
            "; benchmark generated from clarirs\n(set-info :status unknown)\n(check-sat)\n"
        );
    }

    #[test]
    fn test_shallow_repr_leaf() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        // Leaf nodes are unchanged regardless of depth
        assert_eq!(x.to_smtlib_shallow(0), "x");
        assert_eq!(x.to_smtlib_shallow(2), "x");
    }

    #[test]
    fn test_shallow_repr_depth_limit() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();
        let add = ctx.add(&x, &y).unwrap();
        let neg = ctx.neg(&add).unwrap();

        // Full repr
        assert_eq!(neg.to_smtlib(), "(bvneg (bvadd x y))");

        // Depth 0: children replaced with ...
        assert_eq!(neg.to_smtlib_shallow(0), "(bvneg ...)");

        // Depth 1: one level of children shown, their children replaced
        assert_eq!(neg.to_smtlib_shallow(1), "(bvneg (bvadd ... ...))");

        // Depth 2: full tree (only 2 deep)
        assert_eq!(neg.to_smtlib_shallow(2), "(bvneg (bvadd x y))");
    }

    #[test]
    fn test_symbol_simple_names_unquoted() {
        let ctx = Context::new();
        for name in [
            "x",
            "mem_7ffe_1_64",
            "cgc-flag-byte-0",
            "a.b/c<=>?!@$%^&*+~",
        ] {
            assert_eq!(ctx.bvs(name, 32).unwrap().to_smtlib(), name);
            assert_eq!(ctx.bools(name).unwrap().to_smtlib(), name);
        }
    }

    #[test]
    fn test_symbol_quoted_when_not_simple() {
        let ctx = Context::new();
        for name in [
            "Func_read_Arg#0",
            "mem_7ffe{UNINITIALIZED}",
            "has space",
            "[mem_7ffe_1_64]",
            "ailexpr_(r0<64> Add 0x8<64>)",
            "0starts_with_digit",
            "",
        ] {
            let quoted = format!("|{name}|");
            assert_eq!(ctx.bvs(name, 32).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.bools(name).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.fps(name, FSort::f64()).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.strings(name).unwrap().to_smtlib(), quoted);
        }
    }

    #[test]
    fn test_symbol_reserved_words_quoted() {
        let ctx = Context::new();
        for name in [
            "_",
            "!",
            "let",
            "forall",
            "par",
            "STRING",
            "assert",
            "check-sat",
            "set-option",
        ] {
            let quoted = format!("|{name}|");
            assert_eq!(ctx.bvs(name, 32).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.bools(name).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.fps(name, FSort::f64()).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.strings(name).unwrap().to_smtlib(), quoted);
        }
        for name in ["Let", "string", "lets", "assert_0"] {
            assert_eq!(ctx.bvs(name, 32).unwrap().to_smtlib(), name);
        }
    }

    #[test]
    fn test_symbol_solver_reserved_prefix_quoted() {
        let ctx = Context::new();
        for name in ["@x", ".x", "@", "."] {
            let quoted = format!("|{name}|");
            assert_eq!(ctx.bvs(name, 32).unwrap().to_smtlib(), quoted);
            assert_eq!(ctx.strings(name).unwrap().to_smtlib(), quoted);
        }
    }

    #[test]
    fn test_symbol_escapes_pipe_and_backslash() {
        let ctx = Context::new();
        // Escaped the way z3 prints and reads them back, so the name survives a round trip.
        for (name, expected) in [
            ("pipe|name", "|pipe\\|name|"),
            ("back\\slash", "|back\\\\slash|"),
            ("[p_0_64 | q_1_64]", "|[p_0_64 \\| q_1_64]|"),
            ("both|and\\here", "|both\\|and\\\\here|"),
        ] {
            assert_eq!(ctx.bvs(name, 32).unwrap().to_smtlib(), expected);
            assert_eq!(ctx.bools(name).unwrap().to_smtlib(), expected);
            assert_eq!(ctx.fps(name, FSort::f64()).unwrap().to_smtlib(), expected);
            assert_eq!(ctx.strings(name).unwrap().to_smtlib(), expected);
        }
    }

    #[test]
    fn test_constraints_to_smtlib_quotes_declaration_and_use() {
        let ctx = Context::new();
        let x = ctx.bvs("has space", 8).unwrap();
        let c = ctx.eq_(&x, ctx.bvv(BitVec::from((5, 8))).unwrap()).unwrap();
        let smt = constraints_to_smtlib(&[c]).unwrap();
        assert!(smt.contains("(declare-fun |has space| () (_ BitVec 8))\n"));
        assert!(smt.contains("(assert (= |has space| (_ bv5 8)))\n"));
    }

    #[test]
    fn test_let_shared_subexpression() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();
        let add = ctx.add(&x, &y).unwrap();
        let mul = ctx.mul(&add, &add).unwrap();
        assert_eq!(mul.to_smtlib(), "(let ((a!1 (bvadd x y))) (bvmul a!1 a!1))");
        // The shallow rendering stays a plain tree.
        assert_eq!(mul.to_smtlib_shallow(2), "(bvmul (bvadd x y) (bvadd x y))");
    }

    #[test]
    fn test_let_not_used_for_leaves_or_unshared_nodes() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let one = ctx.bvv(BitVec::from((1, 64))).unwrap();
        let a = ctx.udiv(&x, &one).unwrap();
        let b = ctx.urem(&x, &one).unwrap();
        assert_eq!(
            ctx.sub(&a, &b).unwrap().to_smtlib(),
            "(bvsub (bvudiv x (_ bv1 64)) (bvurem x (_ bv1 64)))"
        );
    }

    #[test]
    fn test_let_nesting_follows_dependencies() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64).unwrap();
        let y = ctx.bvs("y", 64).unwrap();
        // Two independent shared nodes share one parallel `let`; a shared node
        // built from them goes in a nested one.
        let a = ctx.udiv(&x, &y).unwrap();
        let b = ctx.urem(&x, &y).unwrap();
        let c = ctx.sub(&a, &b).unwrap();
        let d = ctx.sdiv(&c, &c).unwrap();
        let e = ctx.srem(&d, &a).unwrap();
        let f = ctx.ult(&e, &b).unwrap();
        assert_eq!(
            f.to_smtlib(),
            "(let ((a!1 (bvudiv x y)) (a!2 (bvurem x y))) \
             (let ((a!3 (bvsub a!1 a!2))) \
             (bvult (bvsrem (bvsdiv a!3 a!3) a!1) a!2)))"
        );
    }

    #[test]
    fn test_let_output_is_linear_in_dag_size() {
        let ctx = Context::new();
        // 200 levels of `t = t / t`: 2^200 nodes as a tree, 200 as a DAG.
        let mut t = ctx.bvs("x", 64).unwrap();
        for _ in 0..200 {
            t = ctx.udiv(&t, &t).unwrap();
        }
        let smt = t.to_smtlib();
        assert_eq!(smt.matches("bvudiv").count(), 200);
        assert_eq!(smt.matches("(let ").count(), 199);
        assert!(smt.starts_with("(let ((a!1 (bvudiv x x))) (let ((a!2 (bvudiv a!1 a!1))) "));
        assert!(smt.ends_with(&format!("(bvudiv a!199 a!199){}", ")".repeat(199))));
    }

    #[test]
    fn test_let_names_avoid_variable_names() {
        let ctx = Context::new();
        let x = ctx.bvs("a!1", 64).unwrap();
        let y = ctx.bvs("a!!7", 64).unwrap();
        let z = ctx.bvs("a!x", 64).unwrap();
        let add = ctx.udiv(ctx.udiv(&x, &y).unwrap(), &z).unwrap();
        let mul = ctx.urem(&add, &add).unwrap();
        assert_eq!(
            mul.to_smtlib(),
            "(let ((a!!!1 (bvudiv (bvudiv a!1 a!!7) a!x))) (bvurem a!!!1 a!!!1))"
        );
    }

    #[test]
    fn test_constraints_to_smtlib_uses_let_per_assert() {
        let ctx = Context::new();
        let x = ctx.bvs("x", 8).unwrap();
        let y = ctx.bvs("y", 8).unwrap();
        let q = ctx.udiv(&x, &y).unwrap();
        let c0 = ctx.ult(&q, ctx.urem(&q, &y).unwrap()).unwrap();
        let c1 = ctx.ugt(&q, &y).unwrap();
        let smt = constraints_to_smtlib(&[c0, c1]).unwrap();
        assert!(smt.contains("(assert (let ((a!1 (bvudiv x y))) (bvult a!1 (bvurem a!1 y))))\n"));
        assert!(smt.contains("(assert (bvugt (bvudiv x y) y))\n"));
    }
}
