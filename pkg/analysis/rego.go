package analysis

import (
	"fmt"

	"github.com/open-policy-agent/opa/v1/ast"
)

// violationRuleName is the conventional Gatekeeper rule that reports a
// violation of a constraint.
const violationRuleName = "violation"

// analyzeRego statically analyzes the Rego source of a ConstraintTemplate
// target. Unparseable modules are skipped: syntax errors are reported by
// template compilation, not by this analysis.
func analyzeRego(targetName, src string) []Finding {
	// Templates may use either Rego v1 syntax or the classic v0 syntax, so
	// try v1 first and fall back to v0.
	module, err := ast.ParseModuleWithOpts("template.rego", src, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		module, err = ast.ParseModuleWithOpts("template.rego", src, ast.ParserOptions{RegoVersion: ast.RegoV0})
		if err != nil {
			return nil
		}
	}

	var findings []Finding
	for _, rule := range module.Rules {
		if rule.Head == nil || string(rule.Head.Name) != violationRuleName {
			continue
		}
		a := &regoAnalyzer{
			target:   targetName,
			location: fmt.Sprintf("rego rule %q", violationRuleName),
		}
		a.checkRule(rule)
		findings = append(findings, a.findings...)
	}
	return findings
}

type regoAnalyzer struct {
	target   string
	location string
	findings []Finding
}

func (a *regoAnalyzer) add(kind Kind, reason string) {
	a.findings = append(a.findings, Finding{
		Kind:     kind,
		Engine:   EngineRego,
		Target:   a.target,
		Location: a.location,
		Reason:   reason,
	})
}

func (a *regoAnalyzer) checkRule(rule *ast.Rule) {
	body := rule.Body
	if len(body) == 0 || (len(body) == 1 && isTrueExpr(body[0])) {
		a.add(KindAlwaysTrue, "violation rule has an empty or `true` body, so it fires for every reviewed object: every matching object is reported as a violation")
		return
	}
	if allConstantAssignments(body) {
		a.add(KindAlwaysTrue, "violation rule body only assigns constants and has no conditions, so it fires for every reviewed object: every matching object is reported as a violation")
		return
	}
	for _, expr := range body {
		if isFalseExpr(expr) {
			a.add(KindAlwaysFalse, "violation rule body contains the literal `false`, so the rule can never fire and the constraint imposes no restriction")
			return
		}
	}
	a.checkContradiction(body)
}

// allConstantAssignments reports whether every expression in the body is a
// constant assignment, in which case the body always succeeds.
func allConstantAssignments(body ast.Body) bool {
	for _, expr := range body {
		if !expr.IsAssignment() {
			return false
		}
		operands := expr.Operands()
		if len(operands) != 2 || !isConstantScalar(operands[1].Value) {
			return false
		}
	}
	return len(body) > 0
}

// checkContradiction detects equality conditions on the same reference with
// incompatible constant values within a single rule body.
func (a *regoAnalyzer) checkContradiction(body ast.Body) {
	eqs := make(map[string]ast.Value)
	eqDesc := make(map[string]string)
	neqs := make(map[string]ast.Value)
	for _, expr := range body {
		op := expr.Operator()
		if op == nil {
			continue
		}
		var isEq, isNeq bool
		switch {
		case op.Equal(ast.Equality.Ref()) || op.Equal(ast.Equal.Ref()):
			isEq = true
		case op.Equal(ast.NotEqual.Ref()):
			isNeq = true
		default:
			continue
		}
		operands := expr.Operands()
		if len(operands) != 2 {
			continue
		}
		ref, constant, ok := refConstantPair(operands[0], operands[1])
		if !ok {
			continue
		}
		key := ref.String()
		desc := fmt.Sprintf("%v", constant)
		if isEq {
			if prev, dup := eqs[key]; dup && prev.Compare(constant) != 0 {
				a.add(KindContradiction, fmt.Sprintf("violation rule body requires %s to equal both %s and %v, which is impossible, so the rule can never fire and the constraint imposes no restriction", key, eqDesc[key], constant))
				return
			}
			eqs[key] = constant
			eqDesc[key] = desc
			if prev, dup := neqs[key]; dup && prev.Compare(constant) == 0 {
				a.add(KindContradiction, fmt.Sprintf("violation rule body requires %s to both equal and not equal %v, which is impossible, so the rule can never fire and the constraint imposes no restriction", key, constant))
				return
			}
		}
		if isNeq {
			neqs[key] = constant
			if prev, dup := eqs[key]; dup && prev.Compare(constant) == 0 {
				a.add(KindContradiction, fmt.Sprintf("violation rule body requires %s to both equal and not equal %v, which is impossible, so the rule can never fire and the constraint imposes no restriction", key, constant))
				return
			}
		}
	}
}

// refConstantPair matches a comparison between a reference (e.g.
// input.review.object.spec.replicas) and a constant scalar, in either order.
func refConstantPair(a, b *ast.Term) (ast.Ref, ast.Value, bool) {
	if ref, ok := a.Value.(ast.Ref); ok && isConstantScalar(b.Value) {
		return ref, b.Value, true
	}
	if ref, ok := b.Value.(ast.Ref); ok && isConstantScalar(a.Value) {
		return ref, a.Value, true
	}
	return nil, nil, false
}

func isConstantScalar(v ast.Value) bool {
	switch v.(type) {
	case ast.String, ast.Number, ast.Boolean, ast.Null:
		return true
	}
	return false
}

func isTrueExpr(expr *ast.Expr) bool {
	term, ok := expr.Terms.(*ast.Term)
	if !ok {
		return false
	}
	b, ok := term.Value.(ast.Boolean)
	return ok && bool(b)
}

func isFalseExpr(expr *ast.Expr) bool {
	term, ok := expr.Terms.(*ast.Term)
	if !ok {
		return false
	}
	b, ok := term.Value.(ast.Boolean)
	return ok && !bool(b)
}
