package analysis

import (
	"fmt"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
)

const maxLocationLen = 120

// analyzeCELExpression statically analyzes a single CEL validation
// expression. Unparseable expressions are skipped: syntax errors are
// reported by template compilation, not by this analysis.
func analyzeCELExpression(targetName, expression string) []Finding {
	env, err := cel.NewEnv()
	if err != nil {
		return nil
	}
	parsed, issues := env.Parse(expression)
	if issues != nil && issues.Err() != nil {
		return nil
	}

	a := &celAnalyzer{
		target:   targetName,
		location: truncate(expression),
		seen:     make(map[string]struct{}),
	}
	root := ast.NavigateAST(parsed.NativeRep())
	a.checkLiteral(root)
	a.walk(root)
	return a.findings
}

type celAnalyzer struct {
	target   string
	location string
	findings []Finding
	seen     map[string]struct{}
}

func (a *celAnalyzer) add(kind Kind, reason string) {
	key := string(kind) + "|" + reason
	if _, ok := a.seen[key]; ok {
		return
	}
	a.seen[key] = struct{}{}
	a.findings = append(a.findings, Finding{
		Kind:     kind,
		Engine:   EngineCEL,
		Target:   a.target,
		Location: fmt.Sprintf("validation expression %q", a.location),
		Reason:   reason,
	})
}

// checkLiteral reports expressions that are nothing but a boolean literal.
func (a *celAnalyzer) checkLiteral(root ast.NavigableExpr) {
	if root.Kind() != ast.LiteralKind {
		return
	}
	b, ok := root.AsLiteral().Value().(bool)
	if !ok {
		return
	}
	if b {
		a.add(KindAlwaysTrue, "expression is the literal `true`: it passes for every object, so this rule imposes no constraint")
	} else {
		a.add(KindAlwaysFalse, "expression is the literal `false`: it fails for every object, so every matching object is rejected")
	}
}

func (a *celAnalyzer) walk(e ast.NavigableExpr) {
	if e.Kind() == ast.CallKind {
		a.checkCall(e)
		// Check conjunctions for contradictions at each maximal AND node
		// (an AND that is not itself nested inside another AND).
		if e.AsCall().FunctionName() == operators.LogicalAnd && !insideAnd(e) {
			a.checkContradiction(e)
		}
	}
	for _, child := range e.Children() {
		a.walk(child)
	}
}

func insideAnd(e ast.NavigableExpr) bool {
	parent, ok := e.Parent()
	return ok && parent.Kind() == ast.CallKind && parent.AsCall().FunctionName() == operators.LogicalAnd
}

func (a *celAnalyzer) checkCall(e ast.NavigableExpr) {
	call := e.AsCall()
	args := call.Args()
	switch call.FunctionName() {
	case operators.Equals:
		if len(args) == 2 && canonicalKey(args[0]) == canonicalKey(args[1]) {
			a.add(KindAlwaysTrue, fmt.Sprintf("subexpression compares %s to itself with `==`, so it is always true and imposes no constraint", describeOperand(args[0])))
		}
	case operators.NotEquals:
		if len(args) == 2 && canonicalKey(args[0]) == canonicalKey(args[1]) {
			a.add(KindAlwaysFalse, fmt.Sprintf("subexpression compares %s to itself with `!=`, so it is always false", describeOperand(args[0])))
		}
	case operators.LogicalOr:
		if len(args) == 2 && (isBoolLiteral(args[0], true) || isBoolLiteral(args[1], true)) {
			a.add(KindAlwaysTrue, "subexpression has the form `true || ...`: it is true for every object and imposes no constraint")
		}
	case operators.LogicalAnd:
		if len(args) == 2 && (isBoolLiteral(args[0], false) || isBoolLiteral(args[1], false)) {
			a.add(KindAlwaysFalse, "subexpression has the form `false && ...`: it is false for every object")
		}
	}
}

// eqFact records a `reference == literal` comparison.
type eqFact struct {
	refKey  string
	refDesc string
	litKey  string
	litDesc string
}

// checkContradiction looks for conjunctions that require the same reference
// to hold two incompatible values, which can never be satisfied.
func (a *celAnalyzer) checkContradiction(root ast.NavigableExpr) {
	conjuncts := flattenAnd(root)
	if len(conjuncts) < 2 {
		return
	}
	eqs := make(map[string]eqFact)
	neqs := make(map[string]eqFact)
	for _, c := range conjuncts {
		if c.Kind() != ast.CallKind {
			continue
		}
		call := c.AsCall()
		fact, ok := comparisonFact(call)
		if !ok {
			continue
		}
		switch call.FunctionName() {
		case operators.Equals:
			if prev, dup := eqs[fact.refKey]; dup && prev.litKey != fact.litKey {
				a.add(KindContradiction, fmt.Sprintf("expression requires %s to equal both %s and %s, which is impossible, so it can never be true", fact.refDesc, prev.litDesc, fact.litDesc))
			}
			eqs[fact.refKey] = fact
			if prev, dup := neqs[fact.refKey]; dup && prev.litKey == fact.litKey {
				a.add(KindContradiction, fmt.Sprintf("expression requires %s to both equal and not equal %s, which is impossible, so it can never be true", fact.refDesc, fact.litDesc))
			}
		case operators.NotEquals:
			neqs[fact.refKey] = fact
			if prev, dup := eqs[fact.refKey]; dup && prev.litKey == fact.litKey {
				a.add(KindContradiction, fmt.Sprintf("expression requires %s to both equal and not equal %s, which is impossible, so it can never be true", fact.refDesc, fact.litDesc))
			}
		}
	}
}

// comparisonFact extracts a reference-vs-literal comparison from a call, in
// either operand order.
func comparisonFact(call ast.CallExpr) (eqFact, bool) {
	args := call.Args()
	if len(args) != 2 {
		return eqFact{}, false
	}
	for i, side := range args {
		other := args[1-i]
		if other.Kind() != ast.LiteralKind || side.Kind() == ast.LiteralKind {
			continue
		}
		lit := other.AsLiteral()
		return eqFact{
			refKey:  canonicalKey(side),
			refDesc: describeOperand(side),
			litKey:  fmt.Sprintf("%T:%v", lit.Value(), lit.Value()),
			litDesc: fmt.Sprintf("%v", lit.Value()),
		}, true
	}
	return eqFact{}, false
}

// flattenAnd returns the top-level conjuncts of an expression: the expression
// itself if it is not a logical AND, or the flattened AND operands.
func flattenAnd(e ast.NavigableExpr) []ast.NavigableExpr {
	if e.Kind() == ast.CallKind && e.AsCall().FunctionName() == operators.LogicalAnd {
		var out []ast.NavigableExpr
		for _, arg := range e.AsCall().Args() {
			if nav, ok := arg.(ast.NavigableExpr); ok {
				out = append(out, flattenAnd(nav)...)
			}
		}
		return out
	}
	return []ast.NavigableExpr{e}
}

func isBoolLiteral(e ast.Expr, want bool) bool {
	if e.Kind() != ast.LiteralKind {
		return false
	}
	b, ok := e.AsLiteral().Value().(bool)
	return ok && b == want
}

// canonicalKey returns a stable structural key for an expression, used to
// detect that two subexpressions are identical.
func canonicalKey(e ast.Expr) string {
	switch e.Kind() {
	case ast.IdentKind:
		return "ident(" + e.AsIdent() + ")"
	case ast.LiteralKind:
		lit := e.AsLiteral()
		return fmt.Sprintf("lit(%T:%v)", lit.Value(), lit.Value())
	case ast.SelectKind:
		sel := e.AsSelect()
		return "select(" + canonicalKey(sel.Operand()) + "." + sel.FieldName() + ")"
	case ast.CallKind:
		call := e.AsCall()
		var b strings.Builder
		b.WriteString("call(" + call.FunctionName())
		if call.IsMemberFunction() {
			b.WriteString(" target=" + canonicalKey(call.Target()))
		}
		for _, arg := range call.Args() {
			b.WriteString(" " + canonicalKey(arg))
		}
		b.WriteString(")")
		return b.String()
	case ast.ListKind:
		list := e.AsList()
		keys := make([]string, 0, len(list.Elements()))
		for _, elem := range list.Elements() {
			keys = append(keys, canonicalKey(elem))
		}
		return "list(" + strings.Join(keys, ",") + ")"
	case ast.MapKind:
		m := e.AsMap()
		keys := make([]string, 0, len(m.Entries()))
		for _, entry := range m.Entries() {
			if entry.Kind() == ast.MapEntryKind {
				kv := entry.AsMapEntry()
				keys = append(keys, canonicalKey(kv.Key())+"="+canonicalKey(kv.Value()))
			}
		}
		return "map(" + strings.Join(keys, ",") + ")"
	case ast.ComprehensionKind, ast.UnspecifiedExprKind:
		// Comprehensions over the same target with the same source text are
		// deterministic; fall back to a coarse key to avoid false claims of
		// identity between different comprehensions.
		return fmt.Sprintf("expr(kind=%d)", e.Kind())
	}
	return fmt.Sprintf("expr(kind=%d)", e.Kind())
}

// describeOperand renders an operand in a short human-readable form for use
// in finding reasons.
func describeOperand(e ast.Expr) string {
	switch e.Kind() {
	case ast.IdentKind:
		return fmt.Sprintf("%q", e.AsIdent())
	case ast.SelectKind:
		sel := e.AsSelect()
		base := describeOperand(sel.Operand())
		return strings.TrimSuffix(base, `"`) + "." + sel.FieldName() + `"`
	case ast.LiteralKind:
		return fmt.Sprintf("%v", e.AsLiteral().Value())
	default:
		return "an expression"
	}
}

func truncate(s string) string {
	if len(s) <= maxLocationLen {
		return s
	}
	return s[:maxLocationLen] + "..."
}
