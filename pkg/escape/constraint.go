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

// Constraint is the analyzer's dependency-free view of a loaded Gatekeeper
// constraint. It mirrors the relevant parts of spec.match while staying
// independent of the Kubernetes and frameworks type systems so the hot path
// remains allocation-light and testable.
type Constraint struct {
	// Ref identifies the constraint.
	Ref PolicyRef
	// Disabled is true when spec.disabled is set to true.
	Disabled bool
	// Labels and Annotations are the constraint object's metadata.
	Labels      map[string]string
	Annotations map[string]string
	// Match is the parsed spec.match block.
	Match Match
}

// Match mirrors github.com/open-policy-agent/gatekeeper/v3/pkg/mutation/match.Match
// for the fields relevant to escape-path analysis.
type Match struct {
	// Kinds lists the resource types the constraint applies to.
	Kinds []KindMatcher
	// Namespaces is the optional namespace allowlist; entries support the same
	// front/end glob semantics as pkg/wildcard.
	Namespaces []string
	// ExcludedNamespaces is the optional namespace denylist; entries support
	// the same glob semantics as pkg/wildcard.
	ExcludedNamespaces []string
	// NamespaceSelector selects namespaces by labels.
	NamespaceSelector *LabelSelector
	// LabelSelector selects the reviewed resource by labels.
	LabelSelector *LabelSelector
}

// KindMatcher mirrors match.Kinds.
type KindMatcher struct {
	APIGroups []string
	Kinds     []string
}

// LabelSelector is a minimal mirror of metav1.LabelSelector.
type LabelSelector struct {
	MatchLabels      map[string]string
	MatchExpressions []LabelExpression
}

// LabelExpression mirrors metav1.LabelSelectorRequirement.
type LabelExpression struct {
	Key      string
	Operator string
	Values   []string
}

// TargetKind is a resolved group/kind pair from Match.Kinds; empty group/kind
// means the wildcard ("*") value.
type TargetKind struct {
	Group string
	Kind  string
}

// Targets resolves the match.kinds block to concrete group/kind pairs, applying
// the same wildcard defaults as Gatekeeper matching (no kinds means "*/*").
func (m *Match) Targets() []TargetKind {
	if len(m.Kinds) == 0 {
		return []TargetKind{{Group: "*", Kind: "*"}}
	}
	var targets []TargetKind
	for _, km := range m.Kinds {
		groups := km.APIGroups
		if len(groups) == 0 {
			groups = []string{"*"}
		}
		kinds := km.Kinds
		if len(kinds) == 0 {
			kinds = []string{"*"}
		}
		for _, group := range groups {
			if group == "" {
				group = "*"
			}
			for _, kind := range kinds {
				if kind == "" {
					kind = "*"
				}
				targets = append(targets, TargetKind{Group: group, Kind: kind})
			}
		}
	}
	if len(targets) == 0 {
		return []TargetKind{{Group: "*", Kind: "*"}}
	}
	return targets
}
