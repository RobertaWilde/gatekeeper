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

// Package escape implements static detection of policy escape paths for
// Gatekeeper constraints.
//
// When a constraint is loaded by the constraint controller, the analyzer
// inspects its match scope together with environment-wide signals (privileged
// service accounts, bypass annotations and exemption labels) and produces a
// report structured as a "policy -> escape condition -> affected resources"
// table. The analysis is pure string/slice logic with no API calls so that
// analyzing one thousand constraints stays well below one second.
package escape

import "time"

// ConditionType identifies the class of a detected policy escape condition.
type ConditionType string

const (
	// ConditionPolicyDisabled marks a constraint carrying spec.disabled=true.
	// A disabled constraint enforces nothing, so its whole target surface is
	// unprotected.
	ConditionPolicyDisabled ConditionType = "policy-disabled"
	// ConditionWildcardNamespace marks a wildcard namespace pattern in
	// spec.match.namespaces or spec.match.excludedNamespaces that opens a
	// namespace-scoped bypass path (for example excludedNamespaces: ["*"]).
	ConditionWildcardNamespace ConditionType = "wildcard-namespace"
	// ConditionPrivilegedNamespace marks a privileged/system namespace (such as
	// kube-system or the Gatekeeper namespace) that is excluded explicitly or
	// falls outside a constraint's namespace allowlist.
	ConditionPrivilegedNamespace ConditionType = "privileged-namespace"
	// ConditionConfigExclusion marks a Config spec.match.excludedNamespaces
	// entry that skips the webhook for every constraint in the namespace.
	ConditionConfigExclusion ConditionType = "config-namespace-exclusion"
	// ConditionExemptionLabel marks an exemption label (default
	// admission.gatekeeper.sh/ignore) present on a namespace. Presence is
	// enough: an empty label value still excludes the namespace through the
	// webhook namespaceSelector (operator DoesNotExist).
	ConditionExemptionLabel ConditionType = "exemption-label"
	// ConditionBypassAnnotation marks an annotation signature on a constraint
	// or namespace that signals a bypass/skip marker.
	ConditionBypassAnnotation ConditionType = "bypass-annotation"
	// ConditionPrivilegedPrincipal marks a privileged user, group or service
	// account (for example the Gatekeeper controller ServiceAccount that the
	// admission handler allow-lists) that can traverse the policy scope.
	ConditionPrivilegedPrincipal ConditionType = "privileged-principal"
)

// Severity ranks how directly an escape condition defeats enforcement.
type Severity string

const (
	// SeverityCritical means enforcement is skipped entirely for the path.
	SeverityCritical Severity = "critical"
	// SeverityHigh means a privileged surface is reachable without the policy.
	SeverityHigh Severity = "high"
	// SeverityMedium means a broad or ambiguous path needs review.
	SeverityMedium Severity = "medium"
	// SeverityLow is an informational signal.
	SeverityLow Severity = "low"
)

// PolicyRef identifies the loaded constraint that a report row belongs to.
type PolicyRef struct {
	APIGroup  string `json:"apiGroup,omitempty"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// String renders the policy as "Kind/Name".
func (p PolicyRef) String() string {
	if p.Kind == "" {
		return p.Name
	}
	return p.Kind + "/" + p.Name
}

// Key is the stable map key used by the incremental analyzer.
func (p PolicyRef) Key() string {
	return p.APIGroup + "/" + p.Kind + "/" + p.Namespace + "/" + p.Name
}

// EscapeCondition is the middle column of the report table: the concrete
// condition under which the policy can be bypassed.
type EscapeCondition struct {
	// Type is the machine-readable condition class.
	Type ConditionType `json:"type"`
	// Signal is the human-readable expression of the condition, e.g.
	// `spec.match.excludedNamespaces = ["*"]`.
	Signal string `json:"signal"`
	// Field is the JSON path of the offending configuration, e.g.
	// `spec.match.excludedNamespaces[0]`.
	Field string `json:"field,omitempty"`
	// Value is the exact offending value or pattern.
	Value string `json:"value,omitempty"`
	// Detail explains why the condition is an escape path.
	Detail string `json:"detail"`
}

// AffectedResource describes a resource surface reachable through an escape
// path. At least one of Kind or Principal is set.
type AffectedResource struct {
	// Group and Kind identify the matched resource type; "*" means all kinds.
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind,omitempty"`
	// Namespace is the concrete namespace or namespace pattern the path reaches;
	// "*" means cluster-wide.
	Namespace string `json:"namespace,omitempty"`
	// Principal is the privileged subject that can traverse the path.
	Principal string `json:"principal,omitempty"`
	// Reason explains how the resource is reachable.
	Reason string `json:"reason,omitempty"`
}

// Row is one record of the policy -> escape condition -> affected resources
// table.
type Row struct {
	// Policy is the first table column.
	Policy PolicyRef `json:"policy"`
	// Condition is the second table column.
	Condition EscapeCondition `json:"condition"`
	// AffectedResources is the third table column.
	AffectedResources []AffectedResource `json:"affectedResources"`
	// Severity summarizes the risk of the row.
	Severity Severity `json:"severity"`
	// Detector is the stable identifier of the rule that produced the row.
	Detector string `json:"detector"`
	// Remediation is an optional actionable suggestion.
	Remediation string `json:"remediation,omitempty"`
}

// NamespaceInfo is a static slice of cluster namespace state used to resolve
// wildcard patterns and label/annotation signals concretely.
type NamespaceInfo struct {
	Name        string            `json:"name"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Context carries environment-wide signals shared by every constraint in an
// analysis run. All fields are optional; DefaultContext supplies the built-in
// Gatekeeper signatures.
type Context struct {
	// GatekeeperNamespace is the namespace Gatekeeper runs in. It drives the
	// built-in gatekeeper-admin ServiceAccount bypass signature.
	GatekeeperNamespace string
	// PrivilegedNamespaces are system/platform namespace names or wildcard
	// patterns that host privileged control-plane components.
	PrivilegedNamespaces []string
	// Namespaces is an optional cluster inventory with labels/annotations.
	Namespaces []NamespaceInfo
	// PrivilegedPrincipals are subject patterns (users, groups or ServiceAccount
	// usernames, wildcard supported) considered privileged escape subjects.
	PrivilegedPrincipals []string
	// ExemptionLabels are namespace label keys that switch enforcement off.
	// Matching is presence based so an empty value still counts as exempt.
	ExemptionLabels []string
	// BypassAnnotations are annotation keys or wildcard patterns that mark a
	// constraint or namespace as a bypass/skip marker.
	BypassAnnotations []string
	// ConfigExcludedNamespaces are the Config resource
	// spec.match.excludedNamespaces patterns applied process-wide.
	ConfigExcludedNamespaces []string
}

// ReportStats summarizes a Report.
type ReportStats struct {
	Findings   int                   `json:"findings"`
	Critical   int                   `json:"critical"`
	High       int                   `json:"high"`
	ByType     map[ConditionType]int `json:"byType,omitempty"`
	ByDetector map[string]int        `json:"byDetector,omitempty"`
}

// Report is the full analysis result, including the structured table rows.
type Report struct {
	GeneratedAt time.Time     `json:"generatedAt"`
	Duration    time.Duration `json:"duration"`
	Constraints int           `json:"constraints"`
	Rows        []Row         `json:"rows"`
	Stats       ReportStats   `json:"stats"`
}

// Table column titles mirror the required
// "policy - escape condition - affected resources" structure.
const (
	TableHeaderPolicy    = "策略 Policy"
	TableHeaderCondition = "逃逸条件 Escape Condition"
	TableHeaderResources = "受影响资源 Affected Resources"
)

// Table is the renderable three-column report table.
type Table struct {
	Headers [3]string   `json:"headers"`
	Rows    [][3]string `json:"rows"`
}
