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
	"fmt"
	"testing"
)

// buildBenchmarkConstraints builds n realistic loaded constraints covering
// the detector branches: broad and narrow namespace patterns, scope gaps,
// labels/annotations and a few disabled policies.
func buildBenchmarkConstraints(n int) []*Constraint {
	constraints := make([]*Constraint, 0, n)
	kinds := []string{"Pod", "Deployment", "Service", "ConfigMap"}
	for i := 0; i < n; i++ {
		constraint := &Constraint{
			Ref: PolicyRef{
				APIGroup: "constraints.gatekeeper.sh",
				Kind:     fmt.Sprintf("K8sBenchPolicy%03d", i%25),
				Name:     fmt.Sprintf("bench-policy-%04d", i),
			},
			Labels: map[string]string{
				"app":   "bench",
				"index": fmt.Sprintf("%d", i%10),
			},
			Annotations: map[string]string{},
			Match: Match{
				Kinds: []KindMatcher{{
					APIGroups: []string{"", "apps"},
					Kinds:     []string{kinds[i%len(kinds)]},
				}},
			},
		}

		switch i % 10 {
		case 0:
			constraint.Match.ExcludedNamespaces = []string{"*"}
		case 1:
			constraint.Match.ExcludedNamespaces = []string{"kube-*", "monitoring"}
		case 2:
			constraint.Match.Namespaces = []string{fmt.Sprintf("team-%d-*", i%8)}
		case 3:
			constraint.Match.ExcludedNamespaces = []string{"kube-system"}
		case 4:
			constraint.Annotations["gatekeeper.sh/bypass"] = "true"
		case 5:
			constraint.Disabled = true
		case 6:
			constraint.Match.Namespaces = []string{"prod", "staging"}
		case 7:
			constraint.Match.ExcludedNamespaces = []string{"*-system"}
		case 8:
			constraint.Match.NamespaceSelector = &LabelSelector{
				MatchLabels: map[string]string{"environment": "production"},
			}
		default:
			// Plain cluster-wide constraint with no namespace narrowing.
		}
		constraints = append(constraints, constraint)
	}
	return constraints
}

func benchmarkNamespaces() []NamespaceInfo {
	names := []string{
		"kube-system", "kube-public", "kube-node-lease", "gatekeeper-system",
		"monitoring", "logging", "prod", "staging", "default",
	}
	namespaces := make([]NamespaceInfo, 0, len(names)+4)
	for _, name := range names {
		info := NamespaceInfo{Name: name}
		if name == "kube-system" {
			info.Labels = map[string]string{IgnoreLabelKey: ""}
		}
		if name == "monitoring" {
			info.Annotations = map[string]string{"gatekeeper.sh/bypass": "true"}
		}
		namespaces = append(namespaces, info)
	}
	for i := 0; i < 4; i++ {
		namespaces = append(namespaces, NamespaceInfo{
			Name:   fmt.Sprintf("team-%d-dev", i),
			Labels: map[string]string{"team": fmt.Sprintf("%d", i)},
		})
	}
	return namespaces
}

// BenchmarkAnalyze1000Constraints measures the hot path behind the 1s / 1000
// constraints requirement. Run with:
//
//	go test ./pkg/escape/ -bench=BenchmarkAnalyze1000Constraints -run=^$
func BenchmarkAnalyze1000Constraints(b *testing.B) {
	constraints := buildBenchmarkConstraints(1000)
	namespaces := benchmarkNamespaces()
	opts := []Option{
		WithNamespaceInventory(namespaces...),
		WithPrivilegedPrincipals("system:serviceaccount:kube-system:bench-admin"),
		WithConfigExcludedNamespaces("kube-*"),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		report := Analyze(constraints, opts...)
		if report.Stats.Findings == 0 {
			b.Fatal("expected findings")
		}
	}
}

// BenchmarkReportTableRender measures markdown table rendering for a large
// report.
func BenchmarkReportTableRender(b *testing.B) {
	report := Analyze(buildBenchmarkConstraints(1000),
		WithNamespaceInventory(benchmarkNamespaces()...),
		WithConfigExcludedNamespaces("kube-*"),
	)
	b.ReportAllocs()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		_ = report.MarkdownTable()
	}
}
