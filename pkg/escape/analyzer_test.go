/*
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package escape

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func testConstraint(ref string, mutate func(*Constraint)) *Constraint {
	kind, name, _ := strings.Cut(ref, "/")
	c := &Constraint{
		Ref: PolicyRef{Kind: kind, Name: name},
		Match: Match{
			Kinds: []KindMatcher{{APIGroups: []string{""}, Kinds: []string{"Pod", "Deployment"}}},
		},
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func rowsForDetector(report *Report, detector string) []Row {
	var rows []Row
	for index := range report.Rows {
		row := &report.Rows[index]
		if row.Detector == detector {
			rows = append(rows, *row)
		}
	}
	return rows
}

func findRow(report *Report, detector string, conditionType ConditionType) (Row, bool) {
	for index := range report.Rows {
		row := &report.Rows[index]
		if row.Detector == detector && row.Condition.Type == conditionType {
			return *row, true
		}
	}
	return Row{}, false
}

func affectedNamespaces(row *Row) []string {
	namespaces := make([]string, 0, len(row.AffectedResources))
	for _, resource := range row.AffectedResources {
		namespaces = append(namespaces, resource.Namespace)
	}
	return namespaces
}

// TestBoundary_WildcardNamespaceAll covers the "wildcard namespace" boundary
// where excludedNamespaces: ["*"] disables the policy cluster-wide.
func TestBoundary_WildcardNamespaceAll(t *testing.T) {
	constraint := testConstraint("K8sDenyEverything/deny-everything", func(c *Constraint) {
		c.Match.ExcludedNamespaces = []string{"*"}
	})

	report := Analyze([]*Constraint{constraint})
	require.NotNil(t, report)

	row, ok := findRow(report, detectorNamespaceExclusionWild, ConditionWildcardNamespace)
	require.True(t, ok, "expected wildcard-namespace row, got %+v", report.Rows)
	assert.Equal(t, SeverityCritical, row.Severity)
	assert.Contains(t, row.Condition.Signal, `excludedNamespaces = ["*"]`)
	assert.Equal(t, "*", row.Condition.Value)
	assert.Contains(t, affectedNamespaces(&row), "*")

	kinds := map[string]bool{}
	for _, resource := range row.AffectedResources {
		kinds[resource.Kind] = true
	}
	assert.True(t, kinds["Pod"] && kinds["Deployment"], "affected resources must carry match.kinds, got %v", kinds)
}

// TestBoundary_WildcardNamespacePrivilegedPrefix covers a wildcard exclusion
// such as kube-* that reaches privileged system namespaces.
func TestBoundary_WildcardNamespacePrivilegedPrefix(t *testing.T) {
	constraint := testConstraint("K8sRequiredLabels/require-labels", func(c *Constraint) {
		c.Match.ExcludedNamespaces = []string{"kube-*"}
	})

	report := Analyze([]*Constraint{constraint})
	row, ok := findRow(report, detectorNamespaceExclusionWild, ConditionWildcardNamespace)
	require.True(t, ok)
	assert.Equal(t, SeverityHigh, row.Severity)

	namespaces := affectedNamespaces(&row)
	assert.Contains(t, namespaces, "kube-system")
	assert.Contains(t, namespaces, "kube-public")
	assert.Contains(t, namespaces, "kube-node-lease")
}

// TestBoundary_WildcardAllowlistScopeGap covers the opening scenario: a
// wildcard namespace allowlist (app-*) leaves privileged namespaces outside
// the policy scope.
func TestBoundary_WildcardAllowlistScopeGap(t *testing.T) {
	constraint := testConstraint("K8sAppPolicy/app-only", func(c *Constraint) {
		c.Match.Namespaces = []string{"app-*"}
	})

	report := Analyze([]*Constraint{constraint})
	gapRows := rowsForDetector(report, detectorNamespaceScopeGap)
	require.NotEmpty(t, gapRows, "expected namespace-scope-gap rows for privileged namespaces")

	foundKubeSystem := false
	for _, row := range gapRows {
		assert.Equal(t, ConditionPrivilegedNamespace, row.Condition.Type)
		assert.Equal(t, SeverityHigh, row.Severity)
		assert.Contains(t, row.Condition.Signal, "app-*")
		if slicesContains(affectedNamespaces(&row), "kube-system") {
			foundKubeSystem = true
		}
	}
	assert.True(t, foundKubeSystem, "kube-system must be reported as an affected privileged namespace")

	// A covering wildcard allowlist must not produce gap rows.
	covered := testConstraint("K8sPlatformPolicy/platform", func(c *Constraint) {
		c.Match.Namespaces = []string{"kube-*", "gatekeeper-system"}
	})
	coveredReport := Analyze([]*Constraint{covered})
	assert.Empty(t, rowsForDetector(coveredReport, detectorNamespaceScopeGap))
}

// TestBoundary_PrivilegedServiceAccount covers the privileged ServiceAccount
// detector, including the real Gatekeeper admin self-bypass signature.
func TestBoundary_PrivilegedServiceAccount(t *testing.T) {
	privilegedSA := "system:serviceaccount:kube-system:privileged-admin"
	constraint := testConstraint("K8sRestrictWorkloads/restrict", nil)

	report := Analyze([]*Constraint{constraint}, WithPrivilegedPrincipals(privilegedSA))

	var customRow *Row
	for i := range report.Rows {
		if report.Rows[i].Detector == detectorPrivilegedPrincipal && report.Rows[i].Condition.Value == privilegedSA {
			customRow = &report.Rows[i]
		}
	}
	require.NotNil(t, customRow, "expected privileged-principal row for %s, got %+v", privilegedSA, report.Rows)
	require.Len(t, customRow.AffectedResources, 2)
	assert.Equal(t, privilegedSA, customRow.AffectedResources[0].Principal)
	assert.Equal(t, "kube-system", customRow.AffectedResources[0].Namespace)

	// The built-in Gatekeeper admin SA is a default critical signature because
	// the admission handler allow-lists it before policy evaluation.
	defaultReport := Analyze([]*Constraint{constraint})
	gkRow, ok := findRow(defaultReport, detectorPrivilegedPrincipal, ConditionPrivilegedPrincipal)
	require.True(t, ok, "default context must flag the Gatekeeper admin ServiceAccount")
	assert.Equal(t, SeverityCritical, gkRow.Severity)
	assert.Contains(t, gkRow.Condition.Value, "gatekeeper-system:gatekeeper-admin")

	// A principal whose namespace is outside the constraint allowlist must not
	// be reported for that constraint.
	scoped := testConstraint("K8sAppPolicy/app-only", func(c *Constraint) {
		c.Match.Namespaces = []string{"app-*"}
	})
	scopedReport := Analyze([]*Constraint{scoped}, WithPrivilegedPrincipals(privilegedSA))
	for _, row := range rowsForDetector(scopedReport, detectorPrivilegedPrincipal) {
		assert.NotEqual(t, privilegedSA, row.Condition.Value, "principal outside scope must not produce a row")
	}
}

// TestBoundary_EmptyExemptionLabelValue covers the empty exemption-label
// value boundary: the label key exists with "" and must still be detected as
// an exemption path.
func TestBoundary_EmptyExemptionLabelValue(t *testing.T) {
	constraint := testConstraint("K8sRequiredLabels/require-labels", nil)
	ctx := WithNamespaceInventory(NamespaceInfo{
		Name:   "kube-system",
		Labels: map[string]string{IgnoreLabelKey: ""},
	})

	report := Analyze([]*Constraint{constraint}, ctx)
	row, ok := findRow(report, detectorExemptionLabel, ConditionExemptionLabel)
	require.True(t, ok, "empty-value exemption label must be detected, rows: %+v", report.Rows)
	assert.Equal(t, SeverityCritical, row.Severity)
	assert.Contains(t, row.Condition.Signal, `= ""`)
	assert.Contains(t, row.Condition.Detail, "empty value")
	assert.Contains(t, affectedNamespaces(&row), "kube-system")

	// A non-empty value is detected too.
	nonEmpty := Analyze([]*Constraint{constraint}, WithNamespaceInventory(NamespaceInfo{
		Name:   "app-prod",
		Labels: map[string]string{IgnoreLabelKey: "true"},
	}))
	nonEmptyRow, ok := findRow(nonEmpty, detectorExemptionLabel, ConditionExemptionLabel)
	require.True(t, ok)
	assert.Contains(t, nonEmptyRow.Condition.Signal, `= "true"`)
}

// TestBoundary_DisabledPolicy covers the disabled-policy boundary: a disabled
// constraint yields exactly one critical row and no match-rule noise.
func TestBoundary_DisabledPolicy(t *testing.T) {
	constraint := testConstraint("K8sDeprecatedPolicy/off", func(c *Constraint) {
		c.Disabled = true
		c.Match.ExcludedNamespaces = []string{"*"}
		c.Annotations = map[string]string{"gatekeeper.sh/bypass": "true"}
	})

	report := Analyze([]*Constraint{constraint})
	require.Len(t, report.Rows, 1, "disabled constraint must produce only the disabled row")
	row := report.Rows[0]
	assert.Equal(t, detectorDisabledPolicy, row.Detector)
	assert.Equal(t, ConditionPolicyDisabled, row.Condition.Type)
	assert.Equal(t, SeverityCritical, row.Severity)
	assert.Equal(t, "K8sDeprecatedPolicy/off", row.Policy.String())
	assert.NotEmpty(t, row.AffectedResources)
}

// TestBypassAnnotation covers annotation signature detection on constraints
// and namespace inventory entries.
func TestBypassAnnotation(t *testing.T) {
	constraint := testConstraint("K8sPolicy/annotated", func(c *Constraint) {
		c.Annotations = map[string]string{"gatekeeper.sh/bypass": "approved-by-security"}
	})
	report := Analyze([]*Constraint{constraint})
	row, ok := findRow(report, detectorBypassAnnotation, ConditionBypassAnnotation)
	require.True(t, ok)
	assert.Equal(t, SeverityHigh, row.Severity)
	assert.Contains(t, row.Condition.Signal, "gatekeeper.sh/bypass")

	nsConstraint := testConstraint("K8sPolicy/ns-annotated", nil)
	nsReport := Analyze([]*Constraint{nsConstraint},
		WithBypassAnnotations("custom.example.com/skip"),
		WithNamespaceInventory(NamespaceInfo{
			Name:        "default",
			Annotations: map[string]string{"custom.example.com/skip": "true"},
		}),
	)
	nsRow, ok := findRow(nsReport, detectorBypassAnnotation, ConditionBypassAnnotation)
	require.True(t, ok)
	assert.Contains(t, nsRow.Condition.Signal, "namespace/default")
}

// TestConfigExclusion covers process-wide Config excluded namespaces.
func TestConfigExclusion(t *testing.T) {
	constraint := testConstraint("K8sPolicy/global", nil)
	report := Analyze([]*Constraint{constraint}, WithConfigExcludedNamespaces("kube-*", "deleted-ns"))
	rows := rowsForDetector(report, detectorConfigExclusion)
	require.Len(t, rows, 2)

	var wildcardRow *Row
	for i := range rows {
		if rows[i].Condition.Value == "kube-*" {
			wildcardRow = &rows[i]
		}
	}
	require.NotNil(t, wildcardRow)
	assert.Equal(t, SeverityHigh, wildcardRow.Severity)
	assert.Contains(t, affectedNamespaces(wildcardRow), "kube-system")
}

// TestReportTableStructure verifies the mandatory three-column
// policy -> escape condition -> affected resources table.
func TestReportTableStructure(t *testing.T) {
	constraints := []*Constraint{
		testConstraint("K8sA/a", func(c *Constraint) { c.Match.ExcludedNamespaces = []string{"*"} }),
		testConstraint("K8sB/b", func(c *Constraint) {
			c.Match.Namespaces = []string{"app-*"}
		}),
	}
	report := Analyze(constraints, WithNamespaceInventory(NamespaceInfo{
		Name:   "kube-system",
		Labels: map[string]string{IgnoreLabelKey: ""},
	}))

	table := report.Table()
	require.Len(t, table.Headers, 3)
	assert.Equal(t, TableHeaderPolicy, table.Headers[0])
	assert.Equal(t, TableHeaderCondition, table.Headers[1])
	assert.Equal(t, TableHeaderResources, table.Headers[2])
	require.Len(t, table.Rows, len(report.Rows))
	for _, tableRow := range table.Rows {
		require.Len(t, tableRow, 3)
		assert.NotEmpty(t, tableRow[0], "policy cell")
		assert.NotEmpty(t, tableRow[1], "condition cell")
		assert.NotEmpty(t, tableRow[2], "affected resources cell")
	}

	markdown := report.MarkdownTable()
	assert.Contains(t, markdown, TableHeaderPolicy)
	assert.Contains(t, markdown, TableHeaderCondition)
	assert.Contains(t, markdown, TableHeaderResources)
	assert.Contains(t, markdown, "| --- | --- | --- |")

	text := report.TextTable()
	assert.Contains(t, text, "K8sA/a")
	assert.Contains(t, text, "K8sB/b")

	jsonBytes, err := report.JSON()
	require.NoError(t, err)
	assert.Contains(t, string(jsonBytes), `"affectedResources"`)

	assert.Equal(t, report.Stats.Findings, len(report.Rows))
	assert.Greater(t, report.Stats.Critical, 0)
	assert.NotEmpty(t, report.Stats.ByType)
}

// TestAnalyzerIncremental verifies load-time observe/remove/snapshot semantics.
func TestAnalyzerIncremental(t *testing.T) {
	analyzer := NewAnalyzer()
	first := testConstraint("K8sA/a", func(c *Constraint) { c.Match.ExcludedNamespaces = []string{"*"} })
	second := testConstraint("K8sB/b", func(c *Constraint) { c.Disabled = true })

	rows := analyzer.Observe(first)
	assert.NotEmpty(t, rows)
	analyzer.Observe(second)

	snapshot := analyzer.Snapshot()
	assert.Equal(t, 2, snapshot.Constraints)
	assert.Len(t, snapshot.Rows, len(rows)+1)

	// Re-observing the same policy replaces its rows instead of duplicating.
	first.Match.ExcludedNamespaces = []string{"kube-system"}
	analyzer.Observe(first)
	snapshot = analyzer.Snapshot()
	assert.Equal(t, 2, snapshot.Constraints)
	assert.Len(t, rowsForDetector(snapshot, detectorNamespaceExclusionExact), 1)
	assert.Empty(t, rowsForDetector(snapshot, detectorNamespaceExclusionWild))

	analyzer.Remove(first.Ref)
	snapshot = analyzer.Snapshot()
	assert.Equal(t, 1, snapshot.Constraints)
	assert.Equal(t, "K8sB/b", snapshot.Rows[0].Policy.String())
}

// TestConstraintFromUnstructured verifies the controller-facing conversion.
func TestConstraintFromUnstructured(t *testing.T) {
	object := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1",
		"kind":       "K8sRequiredLabels",
		"metadata": map[string]interface{}{
			"name":        "require-labels",
			"annotations": map[string]interface{}{"gatekeeper.sh/bypass": "true"},
			"labels":      map[string]interface{}{"team": "security"},
		},
		"spec": map[string]interface{}{
			"disabled": true,
			"match": map[string]interface{}{
				"kinds": []interface{}{
					map[string]interface{}{
						"apiGroups": []interface{}{""},
						"kinds":     []interface{}{"Pod"},
					},
				},
				"excludedNamespaces": []interface{}{"kube-*"},
			},
		},
	}}

	constraint, err := ConstraintFromUnstructured(object)
	require.NoError(t, err)
	assert.True(t, constraint.Disabled)
	assert.Equal(t, "K8sRequiredLabels/require-labels", constraint.Ref.String())
	assert.Equal(t, "security", constraint.Labels["team"])
	assert.Equal(t, "true", constraint.Annotations["gatekeeper.sh/bypass"])
	require.Len(t, constraint.Match.Kinds, 1)
	assert.Equal(t, []string{"Pod"}, constraint.Match.Kinds[0].Kinds)
	assert.Equal(t, []string{"kube-*"}, constraint.Match.ExcludedNamespaces)

	// Disabled constraints produce the single disabled row through the
	// controller-facing ObserveUnstructured path.
	analyzer := NewAnalyzer()
	rows, err := analyzer.ObserveUnstructured(object)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, ConditionPolicyDisabled, rows[0].Condition.Type)
}

// TestLoadConstraintsYAML verifies multi-document YAML and List expansion.
func TestLoadConstraintsYAML(t *testing.T) {
	yamlDocument := `
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sOne
metadata:
  name: one
spec:
  match:
    excludedNamespaces: ["*"]
---
apiVersion: v1
kind: List
items:
  - apiVersion: constraints.gatekeeper.sh/v1beta1
    kind: K8sTwo
    metadata:
      name: two
    spec:
      disabled: true
`
	constraints, err := LoadConstraints(strings.NewReader(yamlDocument))
	require.NoError(t, err)
	require.Len(t, constraints, 2)
	assert.Equal(t, "K8sOne/one", constraints[0].Ref.String())
	assert.Equal(t, []string{"*"}, constraints[0].Match.ExcludedNamespaces)
	assert.Equal(t, "K8sTwo/two", constraints[1].Ref.String())
	assert.True(t, constraints[1].Disabled)
}

func slicesContains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

// TestAnalyzeEmptyInput keeps the empty-constraint contract stable.
func TestAnalyzeEmptyInput(t *testing.T) {
	report := Analyze(nil)
	assert.Equal(t, 0, report.Constraints)
	assert.Empty(t, report.Rows)
	assert.Contains(t, report.MarkdownTable(), "no escape paths detected")
}

// TestPerformance_1000ConstraintsUnderOneSecond enforces the stated performance
// threshold: analyzing 1000 constraints must take no more than 1 second.
func TestPerformance_1000ConstraintsUnderOneSecond(t *testing.T) {
	constraints := buildBenchmarkConstraints(1000)

	report := Analyze(constraints,
		WithNamespaceInventory(benchmarkNamespaces()...),
		WithPrivilegedPrincipals("system:serviceaccount:kube-system:bench-admin"),
		WithConfigExcludedNamespaces("kube-*"),
	)

	t.Logf("analyzed %d constraints, %d rows in %s", report.Constraints, report.Stats.Findings, report.Duration)
	assert.Less(t, report.Duration, time.Second, "1000 constraints must analyze within 1s")
	assert.Greater(t, report.Stats.Findings, 0)
}
