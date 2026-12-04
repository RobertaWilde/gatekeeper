// Package analysis provides static analysis of ConstraintTemplate rules.
//
// The analyzer inspects the policy source of a ConstraintTemplate (Rego or
// Kubernetes-native CEL validation) and reports rules that are degenerate:
// expressions that always evaluate to true (the constraint imposes no
// restriction), expressions that always evaluate to false, and mutually
// contradictory conditions that can never be satisfied simultaneously.
//
// The analysis is purely static and conservative: it only reports patterns
// that are provably constant, so well-written constraints produce no
// findings.
package analysis

import "fmt"

// Kind classifies a static analysis finding.
type Kind string

const (
	// KindAlwaysTrue marks a rule or expression that evaluates to true for
	// every object, making it effectively no constraint at all.
	KindAlwaysTrue Kind = "AlwaysTrue"
	// KindAlwaysFalse marks a rule or expression that evaluates to false for
	// every object.
	KindAlwaysFalse Kind = "AlwaysFalse"
	// KindContradiction marks conditions on the same value that cannot be
	// satisfied simultaneously, so the enclosing expression can never hold.
	KindContradiction Kind = "Contradiction"
)

// Engine identifies the policy language a finding belongs to.
type Engine string

const (
	// EngineRego is the Rego policy engine.
	EngineRego Engine = "Rego"
	// EngineCEL is the Kubernetes native validation (CEL) engine.
	EngineCEL Engine = "K8sNativeValidation"
)

// Target describes the policy source of a single ConstraintTemplate target.
type Target struct {
	// Name is the target name, e.g. "admission.k8s.gatekeeper.sh".
	Name string
	// Rego holds the Rego source of the target, if any.
	Rego string
	// CEL holds the CEL validation expressions of the target, if any.
	CEL []string
}

// Finding is a single static analysis result.
type Finding struct {
	// Kind classifies the finding.
	Kind Kind
	// Engine is the policy engine the finding belongs to.
	Engine Engine
	// Target is the ConstraintTemplate target the finding belongs to.
	Target string
	// Location identifies the rule or expression the finding refers to.
	Location string
	// Reason is a human-readable explanation of why the rule is suspicious.
	Reason string
}

func (f Finding) String() string {
	return fmt.Sprintf("[%s] target %q, %s: %s", f.Kind, f.Target, f.Location, f.Reason)
}

// Analyze statically analyzes the policy source of the given targets and
// returns all findings. Targets with unparseable source are skipped: syntax
// and compilation errors are reported by template compilation, not by this
// analysis.
func Analyze(targets []Target) []Finding {
	var findings []Finding
	for _, target := range targets {
		if target.Rego != "" {
			findings = append(findings, analyzeRego(target.Name, target.Rego)...)
		}
		for _, expr := range target.CEL {
			findings = append(findings, analyzeCELExpression(target.Name, expr)...)
		}
	}
	return findings
}
