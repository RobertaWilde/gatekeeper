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
	"strings"
)

// Detector identifiers are stable strings used in reports and tests.
const (
	detectorDisabledPolicy          = "disabled-policy"
	detectorNamespaceExclusionWild  = "namespace-exclusion-wildcard"
	detectorNamespaceExclusionExact = "namespace-exclusion-exact"
	detectorNamespaceScopeGap       = "namespace-scope-gap"
	detectorConfigExclusion         = "config-namespace-exclusion"
	detectorExemptionLabel          = "exemption-label"
	detectorBypassAnnotation        = "bypass-annotation"
	detectorPrivilegedPrincipal     = "privileged-principal"
)

// analyzeConstraint runs every detector for one constraint against the shared
// context. A disabled constraint produces a single critical row because a
// disabled policy enforces nothing and its match-scoped paths are moot.
func analyzeConstraint(c *Constraint, ctx *Context) []Row {
	if c == nil {
		return nil
	}
	if c.Disabled {
		return []Row{newDisabledRow(c)}
	}

	var rows []Row
	rows = append(rows, detectNamespaceExclusions(c, ctx)...)
	rows = append(rows, detectNamespaceScopeGap(c, ctx)...)
	rows = append(rows, detectConfigExclusions(c, ctx)...)
	rows = append(rows, detectExemptionLabels(c, ctx)...)
	rows = append(rows, detectBypassAnnotations(c, ctx)...)
	rows = append(rows, detectPrivilegedPrincipals(c, ctx)...)
	return rows
}

func newDisabledRow(c *Constraint) Row {
	return Row{
		Policy:   c.Ref,
		Detector: detectorDisabledPolicy,
		Severity: SeverityCritical,
		Condition: EscapeCondition{
			Type:   ConditionPolicyDisabled,
			Signal: "spec.disabled = true",
			Field:  "spec.disabled",
			Value:  "true",
			Detail: "The constraint is disabled while loading; Gatekeeper does not evaluate it, so every resource type in its match scope is unprotected.",
		},
		AffectedResources: buildAffected(c, constraintScopeNamespaces(c), "", "constraint is disabled"),
		Remediation:       "Re-enable the constraint or replace it with an enforced policy covering the same resources; keep disablement changes approved and audited.",
	}
}

// detectNamespaceExclusions inspects spec.match.excludedNamespaces for
// wildcard and privileged exact exclusions.
func detectNamespaceExclusions(c *Constraint, ctx *Context) []Row {
	var rows []Row
	if len(c.Match.ExcludedNamespaces) == 0 {
		return nil
	}
	signal := "spec.match.excludedNamespaces = [" + formatQuotedList(c.Match.ExcludedNamespaces) + "]"

	for index, pattern := range c.Match.ExcludedNamespaces {
		if pattern == "" {
			continue
		}
		field := fmt.Sprintf("spec.match.excludedNamespaces[%d]", index)

		if isAllWildcard(pattern) {
			rows = append(rows, Row{
				Policy:   c.Ref,
				Detector: detectorNamespaceExclusionWild,
				Severity: SeverityCritical,
				Condition: EscapeCondition{
					Type:   ConditionWildcardNamespace,
					Signal: signal,
					Field:  field,
					Value:  pattern,
					Detail: "The wildcard exclusion matches every namespace, so the constraint never evaluates any reviewed resource.",
				},
				AffectedResources: buildAffected(c, []string{"*"}, "", "excluded by all-namespace wildcard "+pattern),
				Remediation:       "Replace the global wildcard with explicit namespaces or narrow prefixes, and ensure platform namespaces remain covered by another enforced policy.",
			})
			continue
		}

		if strings.Contains(pattern, "*") {
			matched := matchingCandidates(pattern, knownNamespaces(ctx))
			privilegedMatched := filterPrivilegedNames(matched, ctx)
			severity := SeverityMedium
			detail := fmt.Sprintf("Wildcard exclusion %q reaches namespace(s) %s; resources in those namespaces skip this constraint.", pattern, formatNamespaceList(matched))
			if len(privilegedMatched) > 0 || patternHitsPrivileged(pattern, ctx) {
				severity = SeverityHigh
				detail = fmt.Sprintf("Wildcard exclusion %q covers privileged/platform namespace(s) %s; workloads running there bypass this policy.", pattern, formatNamespaceList(privilegedMatched))
			}
			namespaces := dedupeStrings(matched)
			if len(namespaces) == 0 {
				namespaces = []string{pattern}
			}
			rows = append(rows, Row{
				Policy:   c.Ref,
				Detector: detectorNamespaceExclusionWild,
				Severity: severity,
				Condition: EscapeCondition{
					Type:   ConditionWildcardNamespace,
					Signal: signal,
					Field:  field,
					Value:  pattern,
					Detail: detail,
				},
				AffectedResources: buildAffected(c, namespaces, "", "namespace matches exclusion wildcard "+pattern),
				Remediation:       "Narrow the wildcard to the intended workload namespaces and explicitly verify that kube-system, kube-public, kube-node-lease and the Gatekeeper namespace stay enforced.",
			})
			continue
		}

		if isPrivilegedNamespace(pattern, ctx) {
			rows = append(rows, Row{
				Policy:   c.Ref,
				Detector: detectorNamespaceExclusionExact,
				Severity: SeverityHigh,
				Condition: EscapeCondition{
					Type:   ConditionPrivilegedNamespace,
					Signal: signal,
					Field:  field,
					Value:  pattern,
					Detail: fmt.Sprintf("Namespace %q is explicitly excluded and is a privileged/platform namespace; the policy cannot protect resources created there.", pattern),
				},
				AffectedResources: buildAffected(c, []string{pattern}, "", "explicitly excluded privileged namespace"),
				Remediation:       "Remove the privileged namespace from excludedNamespaces or enforce the policy there through a dedicated, tightly scoped constraint.",
			})
		}
	}
	return rows
}

// detectNamespaceScopeGap flags privileged namespaces that are not covered by
// a non-empty spec.match.namespaces allowlist.
func detectNamespaceScopeGap(c *Constraint, ctx *Context) []Row {
	if len(c.Match.Namespaces) == 0 {
		return nil
	}
	for _, allow := range c.Match.Namespaces {
		if isAllWildcard(allow) {
			return nil
		}
	}

	var rows []Row
	signal := "spec.match.namespaces = [" + formatQuotedList(c.Match.Namespaces) + "]"
	for _, privilegedEntry := range ctx.PrivilegedNamespaces {
		covered := false
		for _, allow := range c.Match.Namespaces {
			if patternsOverlap(allow, privilegedEntry) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		concrete := matchingCandidates(privilegedEntry, knownNamespaces(ctx))
		if len(concrete) == 0 {
			concrete = []string{privilegedEntry}
		}
		for _, namespace := range dedupeStrings(concrete) {
			rows = append(rows, Row{
				Policy:   c.Ref,
				Detector: detectorNamespaceScopeGap,
				Severity: SeverityHigh,
				Condition: EscapeCondition{
					Type:   ConditionPrivilegedNamespace,
					Signal: fmt.Sprintf("%s does not cover privileged namespace %q", signal, namespace),
					Field:  "spec.match.namespaces",
					Value:  namespace,
					Detail: "The namespace allowlist excludes this privileged/platform namespace, so an attacker or privileged workload deploying there bypasses the constraint.",
				},
				AffectedResources: buildAffected(c, []string{namespace}, "", "outside spec.match.namespaces allowlist"),
				Remediation:       "Add the namespace or a covering wildcard (for example kube-*) to spec.match.namespaces, or deploy an equivalent constraint targeting platform namespaces.",
			})
		}
	}
	return rows
}

// detectConfigExclusions reports process-wide Config namespace exclusions.
func detectConfigExclusions(c *Constraint, ctx *Context) []Row {
	var rows []Row
	for index, pattern := range ctx.ConfigExcludedNamespaces {
		if pattern == "" {
			continue
		}
		severity := SeverityHigh
		if isAllWildcard(pattern) {
			severity = SeverityCritical
		}
		matched := matchingCandidates(pattern, knownNamespaces(ctx))
		inScope := make([]string, 0, len(matched))
		for _, namespace := range dedupeStrings(matched) {
			if constraintNamespaceInScope(c, namespace) {
				inScope = append(inScope, namespace)
			}
		}
		var namespaces []string
		switch {
		case len(inScope) > 0:
			namespaces = inScope
		case constraintNamespacePatternInScope(c, pattern):
			namespaces = []string{pattern}
		default:
			// The constraint's own match scope already excludes these namespaces
			// or never includes them, so the Config entry adds no escape path.
			continue
		}
		rows = append(rows, Row{
			Policy:   c.Ref,
			Detector: detectorConfigExclusion,
			Severity: severity,
			Condition: EscapeCondition{
				Type:   ConditionConfigExclusion,
				Signal: fmt.Sprintf("Config spec.match.excludedNamespaces[%d] = %q", index, pattern),
				Field:  "config.spec.match.excludedNamespaces",
				Value:  pattern,
				Detail: "The Gatekeeper Config excludes this namespace from the webhook process, so this constraint is not evaluated for resources in it.",
			},
			AffectedResources: buildAffected(c, namespaces, "", "globally excluded by Gatekeeper Config"),
			Remediation:       "Remove the namespace pattern from Config.spec.match.excludedNamespaces or compensate with a separate admission control covering it.",
		})
	}
	return rows
}

// detectExemptionLabels scans the namespace inventory for exemption labels.
// Label presence is authoritative: a label with an empty value still matches
// the webhook selector `operator: DoesNotExist` exclusion semantics in
// reverse (the namespaceSelector expression requires the key to be absent).
func detectExemptionLabels(c *Constraint, ctx *Context) []Row {
	var rows []Row
	for _, namespace := range ctx.Namespaces {
		for key, value := range namespace.Labels {
			pattern, ok := matchesAnyPattern(key, ctx.ExemptionLabels)
			if !ok {
				continue
			}
			if !namespaceInScope(c, namespace.Name, ctx) {
				continue
			}
			rows = append(rows, Row{
				Policy:   c.Ref,
				Detector: detectorExemptionLabel,
				Severity: SeverityCritical,
				Condition: EscapeCondition{
					Type:   ConditionExemptionLabel,
					Signal: fmt.Sprintf("namespace/%s labels[%q] = %q", namespace.Name, key, value),
					Field:  fmt.Sprintf("namespace/%s.metadata.labels.%s", namespace.Name, key),
					Value:  key + "=" + value,
					Detail: exemptionLabelDetail(key, value == "", pattern),
				},
				AffectedResources: buildAffected(c, []string{namespace.Name}, "", "namespace carries exemption label "+key),
				Remediation:       "Remove the label unless the namespace is on the --exempt-namespace allowlist; remember that an empty label value still exempts the namespace.",
			})
		}
	}
	return rows
}

func exemptionLabelDetail(key string, emptyValue bool, pattern string) string {
	if emptyValue {
		return fmt.Sprintf("Namespace carries exemption label %q with an empty value. Kubernetes labels are presence-based and the Gatekeeper webhook namespaceSelector excludes any namespace where the key exists, so the empty value still bypasses enforcement (signature %q).", key, pattern)
	}
	return fmt.Sprintf("Namespace carries exemption label %q; the Gatekeeper webhook namespaceSelector excludes namespaces where the key exists (signature %q), so admission requests for the namespace never reach this constraint.", key, pattern)
}

// detectBypassAnnotations scans constraint and namespace annotations for
// configurable bypass signatures.
func detectBypassAnnotations(c *Constraint, ctx *Context) []Row {
	var rows []Row
	for key, value := range c.Annotations {
		pattern, ok := matchesAnyPattern(key, ctx.BypassAnnotations)
		if !ok {
			continue
		}
		rows = append(rows, Row{
			Policy:   c.Ref,
			Detector: detectorBypassAnnotation,
			Severity: SeverityHigh,
			Condition: EscapeCondition{
				Type:   ConditionBypassAnnotation,
				Signal: fmt.Sprintf("constraint metadata.annotations[%q] = %q", key, value),
				Field:  "metadata.annotations." + key,
				Value:  key + "=" + value,
				Detail: fmt.Sprintf("Annotation key matches bypass signature %q. Gatekeeper match logic does not interpret annotations, so the marker is a static escape-path signal that must be reviewed against the admission audit trail.", pattern),
			},
			AffectedResources: buildAffected(c, constraintScopeNamespaces(c), "", "constraint carries bypass annotation "+key),
			Remediation:       "Confirm who set the annotation and why; remove it if the policy must remain enforced, and correlate recent admissions with audit logs.",
		})
	}

	for _, namespace := range ctx.Namespaces {
		for key, value := range namespace.Annotations {
			pattern, ok := matchesAnyPattern(key, ctx.BypassAnnotations)
			if !ok {
				continue
			}
			if !namespaceInScope(c, namespace.Name, ctx) {
				continue
			}
			rows = append(rows, Row{
				Policy:   c.Ref,
				Detector: detectorBypassAnnotation,
				Severity: SeverityHigh,
				Condition: EscapeCondition{
					Type:   ConditionBypassAnnotation,
					Signal: fmt.Sprintf("namespace/%s annotations[%q] = %q", namespace.Name, key, value),
					Field:  fmt.Sprintf("namespace/%s.metadata.annotations.%s", namespace.Name, key),
					Value:  key + "=" + value,
					Detail: fmt.Sprintf("Namespace annotation key matches bypass signature %q; review whether external tooling or an operator uses it to skip policy enforcement.", pattern),
				},
				AffectedResources: buildAffected(c, []string{namespace.Name}, "", "namespace carries bypass annotation "+key),
				Remediation:       "Audit the annotation owner and the webhook/controller behavior that consumes it; remove the marker when the exemption is no longer needed.",
			})
		}
	}
	return rows
}

// detectPrivilegedPrincipals links privileged subjects to the constraint
// scope. The built-in Gatekeeper admin ServiceAccount is the only principal
// Gatekeeper itself allow-lists in the admission path; additional patterns are
// operator-supplied risk signatures.
func detectPrivilegedPrincipals(c *Constraint, ctx *Context) []Row {
	var rows []Row
	for _, principal := range ctx.PrivilegedPrincipals {
		if principal == "" {
			continue
		}
		namespacePattern, _ := parseServiceAccountPrincipal(principal)
		if !namespacePatternInScope(c, namespacePattern, ctx) {
			continue
		}

		severity := SeverityHigh
		detail := fmt.Sprintf("Privileged principal %q can act within the constraint's namespace scope; verify its RBAC and any webhook exemptions.", principal)
		if principal == fmt.Sprintf("system:serviceaccount:%s:gatekeeper-admin", ctx.GatekeeperNamespace) {
			severity = SeverityCritical
			detail = "This is the Gatekeeper controller ServiceAccount. The validating admission handler explicitly allows its requests with 'Gatekeeper does not self-manage' before evaluating any constraint, so every policy has this principal-level escape path."
		}

		rows = append(rows, Row{
			Policy:   c.Ref,
			Detector: detectorPrivilegedPrincipal,
			Severity: severity,
			Condition: EscapeCondition{
				Type:   ConditionPrivilegedPrincipal,
				Signal: fmt.Sprintf("admission request userInfo.username = %q", principal),
				Field:  "admission.request.userInfo.username",
				Value:  principal,
				Detail: detail,
			},
			AffectedResources: buildAffected(c, []string{namespacePattern}, principal, "requests issued by privileged principal"),
			Remediation:       "Apply least-privilege RBAC to the principal, keep it out of policy-scoped namespaces where possible, and monitor its admissions; Gatekeeper intentionally does not enforce its own ServiceAccount.",
		})
	}
	return rows
}

func filterPrivilegedNames(names []string, ctx *Context) []string {
	var privileged []string
	for _, name := range names {
		if isPrivilegedNamespace(name, ctx) {
			privileged = append(privileged, name)
		}
	}
	return dedupeStrings(privileged)
}

func formatNamespaceList(names []string) string {
	if len(names) == 0 {
		return "no concrete namespace resolved from cluster inventory"
	}
	return "[" + strings.Join(names, ", ") + "]"
}
