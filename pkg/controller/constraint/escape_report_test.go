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

package constraint

import (
	"testing"

	"github.com/go-logr/logr"
	"github.com/open-policy-agent/gatekeeper/v3/apis/config/v1alpha1"
	"github.com/open-policy-agent/gatekeeper/v3/pkg/controller/config/process"
	"github.com/open-policy-agent/gatekeeper/v3/pkg/escape"
	"github.com/open-policy-agent/gatekeeper/v3/pkg/wildcard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestEscapeReportHookAtConstraintLoad verifies that the constraint
// controller runs the static escape analysis when a constraint is loaded and
// removes its rows when the constraint is deleted.
func TestEscapeReportHookAtConstraintLoad(t *testing.T) {
	reconciler := &ReconcileConstraint{log: logr.Discard()}
	instance := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1",
		"kind":       "K8sEscapeHookTest",
		"metadata": map[string]interface{}{
			"name": "hook-constraint",
		},
		"spec": map[string]interface{}{
			"match": map[string]interface{}{
				"kinds": []interface{}{
					map[string]interface{}{
						"apiGroups": []interface{}{""},
						"kinds":     []interface{}{"Pod"},
					},
				},
				"excludedNamespaces": []interface{}{"*"},
			},
		},
	}}

	reconciler.analyzeEscapePaths(instance)

	require.NotNil(t, reconciler.escapeAnalyzer)
	snapshot := reconciler.escapeAnalyzer.Snapshot()
	assert.Equal(t, 1, snapshot.Constraints)

	var foundWildcard bool
	for _, row := range snapshot.Rows {
		if row.Detector == "namespace-exclusion-wildcard" && row.Condition.Value == "*" {
			foundWildcard = true
			assert.Equal(t, "K8sEscapeHookTest/hook-constraint", row.Policy.String())
		}
	}
	assert.True(t, foundWildcard, "load-time hook must record the wildcard escape row")

	// Deletion removes the policy from the report.
	reconciler.removeEscapeReport(instance)
	snapshot = reconciler.escapeAnalyzer.Snapshot()
	assert.Equal(t, 0, snapshot.Constraints)
	assert.Empty(t, snapshot.Rows)
}

// TestEscapeReportHookReceivesConfigExclusions verifies Config
// excludedNamespaces from the process excluder reach the load-time analyzer.
func TestEscapeReportHookReceivesConfigExclusions(t *testing.T) {
	excluder := process.New()
	excluder.Add([]v1alpha1.MatchEntry{{
		Processes:          []string{string(process.Webhook)},
		ExcludedNamespaces: []wildcard.Wildcard{"kube-*"},
	}})

	reconciler := &ReconcileConstraint{
		log:             logr.Discard(),
		processExcluder: excluder,
	}
	instance := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1",
		"kind":       "K8sConfigExclusionHook",
		"metadata": map[string]interface{}{
			"name": "config-exclusion-constraint",
		},
		"spec": map[string]interface{}{
			"match": map[string]interface{}{
				"kinds": []interface{}{
					map[string]interface{}{
						"kinds": []interface{}{"Deployment"},
					},
				},
			},
		},
	}}

	reconciler.analyzeEscapePaths(instance)
	snapshot := reconciler.escapeAnalyzer.Snapshot()

	var configRow *escape.Row
	for i := range snapshot.Rows {
		if snapshot.Rows[i].Detector == "config-namespace-exclusion" {
			configRow = &snapshot.Rows[i]
		}
	}
	require.NotNil(t, configRow, "Config webhook exclusions must be analyzed at load")
	assert.Equal(t, escape.ConditionConfigExclusion, configRow.Condition.Type)
	assert.Contains(t, configRow.Condition.Signal, `"kube-*"`)
}
