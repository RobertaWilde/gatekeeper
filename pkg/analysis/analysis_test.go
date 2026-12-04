package analysis

import (
	"strings"
	"testing"
)

const testTarget = "admission.k8s.gatekeeper.sh"

// alwaysTrueSets holds the three acceptance groups of constraints whose
// rules are always true and therefore impose no constraint. Every rule in
// every group must be detected with a reason.
var alwaysTrueSets = map[string][]Target{
	"cel literal and tautological validations": {
		{
			Name: testTarget,
			CEL: []string{
				"true",
				"object.spec.replicas == object.spec.replicas",
				"true || has(object.metadata.labels)",
			},
		},
	},
	"rego violation rule with empty body": {
		{
			Name: testTarget,
			Rego: `package k8salwaysviolates

violation[{"msg": msg}] {
	msg := "this fires for every object"
}
`,
		},
		{
			Name: testTarget,
			Rego: `package k8salwaysviolates

violation[{"msg": "no body at all"}]
`,
		},
	},
	"mixed cel tautologies": {
		{
			Name: testTarget,
			CEL: []string{
				"object.metadata.name == object.metadata.name",
				"has(object.spec) || true",
			},
		},
	},
}

func TestAnalyze_AlwaysTrueRulesAreAllDetected(t *testing.T) {
	for group, targets := range alwaysTrueSets {
		t.Run(group, func(t *testing.T) {
			ruleCount := 0
			for _, target := range targets {
				ruleCount += len(target.CEL)
				if target.Rego != "" {
					ruleCount++
				}
			}
			findings := Analyze(targets)
			if len(findings) < ruleCount {
				t.Fatalf("Analyze() returned %d findings, want at least one per always-true rule (%d rules): %v", len(findings), ruleCount, findings)
			}
			for _, f := range findings {
				if f.Kind != KindAlwaysTrue {
					t.Errorf("finding kind = %v, want %v (%v)", f.Kind, KindAlwaysTrue, f)
				}
				if f.Reason == "" {
					t.Errorf("finding has no reason: %v", f)
				}
				if f.Location == "" {
					t.Errorf("finding has no location: %v", f)
				}
			}
		})
	}
}

// normalSets holds realistic, well-written constraints that must produce
// zero findings.
var normalSets = map[string][]Target{
	"rego required labels": {
		{
			Name: testTarget,
			Rego: `package k8srequiredlabels

violation[{"msg": msg, "details": {"missing_labels": missing}}] {
	provided := {label | input.review.object.metadata.labels[label]}
	required := {label | label := input.parameters.labels[_]}
	missing := required - provided
	count(missing) > 0
	msg := sprintf("you must provide labels: %v", [missing])
}
`,
		},
	},
	"rego container limits": {
		{
			Name: testTarget,
			Rego: `package k8scontainerlimits

violation[{"msg": msg}] {
	container := input.review.object.spec.containers[_]
	not container.resources.limits.memory
	msg := "container does not have a memory limit"
}

violation[{"msg": msg}] {
	container := input.review.object.spec.containers[_]
	memory := container.resources.limits.memory
	startswith(memory, "1")
	msg := "container memory limit must start with 1"
}
`,
		},
	},
	"cel required labels and replica bounds": {
		{
			Name: testTarget,
			CEL: []string{
				"has(object.metadata.labels) && object.metadata.labels.exists(l, l == 'app')",
				"!has(object.spec.replicas) || (object.spec.replicas >= 1 && object.spec.replicas <= 10)",
				"object.metadata.name.matches('^[a-z][a-z0-9-]*$')",
				"has(params) && has(params.minReplicas) ? object.spec.replicas >= params.minReplicas : true",
			},
		},
	},
}

func TestAnalyze_NormalConstraintsProduceNoFindings(t *testing.T) {
	for group, targets := range normalSets {
		t.Run(group, func(t *testing.T) {
			findings := Analyze(targets)
			if len(findings) != 0 {
				t.Fatalf("Analyze() returned %d findings for a normal constraint, want 0: %v", len(findings), findings)
			}
		})
	}
}

func TestAnalyze_AlwaysFalse(t *testing.T) {
	targets := []Target{
		{
			Name: testTarget,
			CEL: []string{
				"false",
				"object.spec.replicas != object.spec.replicas",
				"false && has(object.metadata.labels)",
			},
		},
		{
			Name: testTarget,
			Rego: `package k8sneverviolates

violation[{"msg": msg}] {
	false
	msg := "never fires"
}
`,
		},
	}
	findings := Analyze(targets)
	if len(findings) != 4 {
		t.Fatalf("Analyze() returned %d findings, want 4: %v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != KindAlwaysFalse {
			t.Errorf("finding kind = %v, want %v (%v)", f.Kind, KindAlwaysFalse, f)
		}
		if f.Reason == "" {
			t.Errorf("finding has no reason: %v", f)
		}
	}
}

func TestAnalyze_Contradiction(t *testing.T) {
	targets := []Target{
		{
			Name: testTarget,
			CEL: []string{
				`object.spec.replicas == 1 && object.spec.replicas == 3`,
				`object.metadata.name == "foo" && object.metadata.name != "foo"`,
				`(object.spec.replicas == 1 && object.spec.replicas == 2) || object.spec.replicas == 3`,
			},
		},
		{
			Name: testTarget,
			Rego: `package k8scontradiction

violation[{"msg": msg}] {
	input.review.object.spec.replicas == 1
	input.review.object.spec.replicas == 3
	msg := "impossible"
}
`,
		},
		{
			Name: testTarget,
			Rego: `package k8scontradiction

violation[{"msg": msg}] {
	input.review.object.metadata.name == "foo"
	input.review.object.metadata.name != "foo"
	msg := "impossible"
}
`,
		},
	}
	findings := Analyze(targets)
	if len(findings) != 5 {
		t.Fatalf("Analyze() returned %d findings, want 5: %v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != KindContradiction {
			t.Errorf("finding kind = %v, want %v (%v)", f.Kind, KindContradiction, f)
		}
		if f.Reason == "" {
			t.Errorf("finding has no reason: %v", f)
		}
	}
}

func TestAnalyze_InvalidSourceIsSkipped(t *testing.T) {
	targets := []Target{
		{Name: testTarget, Rego: "package broken\nviolation[{"},
		{Name: testTarget, CEL: []string{"object.spec.["}},
	}
	if findings := Analyze(targets); len(findings) != 0 {
		t.Fatalf("Analyze() returned findings for unparseable source: %v", findings)
	}
}

func TestFindingStringIncludesReason(t *testing.T) {
	findings := Analyze(alwaysTrueSets["cel literal and tautological validations"])
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range findings {
		if !strings.Contains(f.String(), f.Reason) {
			t.Errorf("Finding.String() %q does not contain the reason %q", f.String(), f.Reason)
		}
	}
}
