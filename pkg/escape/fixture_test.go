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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFixtureBoundaries loads testdata/constraints.yaml and verifies that the
// four required boundaries (wildcard namespaces, privileged ServiceAccount,
// empty exemption label, disabled policy) plus bypass annotations are all
// represented in the report table.
func TestFixtureBoundaries(t *testing.T) {
	file, err := os.Open(filepath.Join("testdata", "constraints.yaml"))
	require.NoError(t, err)
	defer file.Close()

	constraints, err := LoadConstraints(file)
	require.NoError(t, err)
	require.Len(t, constraints, 6)

	report := Analyze(constraints,
		WithNamespaceInventory(
			NamespaceInfo{Name: "kube-system", Labels: map[string]string{IgnoreLabelKey: ""}},
			NamespaceInfo{Name: "monitoring", Annotations: map[string]string{"gatekeeper.sh/bypass": "true"}},
		),
		WithPrivilegedPrincipals("system:serviceaccount:kube-system:privileged-admin"),
		WithConfigExcludedNamespaces("kube-public"),
	)

	// Boundary 1: wildcard namespace exclusion "*" -> critical row on the
	// wildcard-exclude-all policy.
	allRow, ok := findRow(report, detectorNamespaceExclusionWild, ConditionWildcardNamespace)
	require.True(t, ok)
	assert.Equal(t, "K8sDenyAll/wildcard-exclude-all", allRow.Policy.String())
	assert.Equal(t, SeverityCritical, allRow.Severity)

	// Boundary 1b: kube-* prefix reaches privileged namespaces.
	var kubeRow *Row
	for i := range report.Rows {
		if report.Rows[i].Detector == detectorNamespaceExclusionWild && report.Rows[i].Condition.Value == "kube-*" {
			kubeRow = &report.Rows[i]
		}
	}
	require.NotNil(t, kubeRow, "kube-* wildcard exclusion row must exist")
	assert.Contains(t, affectedNamespaces(kubeRow), "kube-system")
	assert.Contains(t, affectedNamespaces(kubeRow), "kube-public")

	// Boundary 1c: app-* allowlist creates scope-gap rows for kube-system.
	gapRows := rowsForDetector(report, detectorNamespaceScopeGap)
	require.NotEmpty(t, gapRows)

	// Boundary 2: privileged ServiceAccount (operator-supplied signature).
	var saRow *Row
	for i := range report.Rows {
		if report.Rows[i].Condition.Type == ConditionPrivilegedPrincipal &&
			report.Rows[i].Condition.Value == "system:serviceaccount:kube-system:privileged-admin" {
			saRow = &report.Rows[i]
		}
	}
	require.NotNil(t, saRow, "privileged ServiceAccount boundary must be detected")

	// Boundary 3: empty-valued exemption label on kube-system.
	labelRow, ok := findRow(report, detectorExemptionLabel, ConditionExemptionLabel)
	require.True(t, ok)
	assert.Contains(t, labelRow.Condition.Signal, `= ""`)

	// Boundary 4: disabled policy produces exactly one row for that policy.
	disabledRows := report.RowsForPolicy("K8sDeprecatedPolicy/disabled-policy")
	require.Len(t, disabledRows, 1)
	assert.Equal(t, ConditionPolicyDisabled, disabledRows[0].Condition.Type)

	// Extra class: bypass annotation on the fixture constraint.
	annotationRows := rowsForDetector(report, detectorBypassAnnotation)
	require.NotEmpty(t, annotationRows)

	// Config exclusion signal is present too.
	configRows := rowsForDetector(report, detectorConfigExclusion)
	require.NotEmpty(t, configRows)

	// The table renders without error and contains every policy.
	markdown := report.MarkdownTable()
	for _, policy := range []string{
		"K8sDenyAll/wildcard-exclude-all",
		"K8sRequiredLabels/wildcard-kube-exclusion",
		"K8sAppMustHaveLabels/app-namespace-scope",
		"K8sNoPrivilegedWorkload/privileged-sa-scope",
		"K8sBypassAnnotated/bypass-annotation-marker",
		"K8sDeprecatedPolicy/disabled-policy",
	} {
		assert.Contains(t, markdown, policy)
	}
}
