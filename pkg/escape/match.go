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

	"github.com/open-policy-agent/gatekeeper/v3/pkg/wildcard"
)

// formatQuotedList renders string values as a quoted, comma-separated list
// suitable for report signals, e.g. ["kube-*", "default"].
func formatQuotedList(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, fmt.Sprintf("%q", value))
	}
	return strings.Join(quoted, ", ")
}

// wildcardMatch reports whether pattern matches candidate using the same
// glob semantics as pkg/wildcard (exact match when no "*" is present).
func wildcardMatch(pattern, candidate string) bool {
	return wildcard.Wildcard(pattern).Matches(candidate)
}

// isAllWildcard reports whether pattern matches every string, e.g. "*".
func isAllWildcard(pattern string) bool {
	return strings.Contains(pattern, "*") && strings.Trim(pattern, "*") == ""
}

// matchingCandidates returns the distinct candidates matched by pattern.
func matchingCandidates(pattern string, candidates []string) []string {
	var matched []string
	seen := make(map[string]bool)
	for _, candidate := range candidates {
		if candidate == "" || seen[candidate] {
			continue
		}
		if wildcardMatch(pattern, candidate) {
			seen[candidate] = true
			matched = append(matched, candidate)
		}
	}
	return matched
}

// patternsOverlap reports whether two namespace patterns can reach the same
// concrete namespace. Both directions are checked because wildcard matching is
// defined from the pattern side.
func patternsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if !strings.Contains(a, "*") && !strings.Contains(b, "*") {
		return a == b
	}
	return wildcardMatch(a, b) || wildcardMatch(b, a)
}

// knownNamespaces returns the resolvable namespace names from the context:
// configured privileged namespaces plus the cluster inventory.
func knownNamespaces(ctx *Context) []string {
	names := make([]string, 0, len(ctx.PrivilegedNamespaces)+len(ctx.Namespaces))
	seen := make(map[string]bool)
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, name := range ctx.PrivilegedNamespaces {
		add(name)
	}
	for _, ns := range ctx.Namespaces {
		add(ns.Name)
	}
	return names
}

// isPrivilegedNamespace reports whether name matches any configured privileged
// namespace entry (entries may themselves be wildcard patterns).
func isPrivilegedNamespace(name string, ctx *Context) bool {
	for _, pattern := range ctx.PrivilegedNamespaces {
		if wildcardMatch(pattern, name) {
			return true
		}
	}
	return false
}

// patternHitsPrivileged reports whether a wildcard pattern overlaps any
// configured privileged namespace entry.
func patternHitsPrivileged(pattern string, ctx *Context) bool {
	for _, privileged := range ctx.PrivilegedNamespaces {
		if patternsOverlap(pattern, privileged) {
			return true
		}
	}
	return false
}

// matchesAnyPattern returns the first pattern matching key.
func matchesAnyPattern(key string, patterns []string) (string, bool) {
	for _, pattern := range patterns {
		if wildcardMatch(pattern, key) {
			return pattern, true
		}
	}
	return "", false
}

// namespaceInScope reports whether a concrete namespace is covered by the
// constraint's own match scope and is not removed by the constraint or Config
// exclusions.
func namespaceInScope(c *Constraint, namespace string, ctx *Context) bool {
	if len(c.Match.Namespaces) > 0 {
		covered := false
		for _, pattern := range c.Match.Namespaces {
			if wildcardMatch(pattern, namespace) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	for _, pattern := range c.Match.ExcludedNamespaces {
		if wildcardMatch(pattern, namespace) {
			return false
		}
	}
	for _, pattern := range ctx.ConfigExcludedNamespaces {
		if wildcardMatch(pattern, namespace) {
			return false
		}
	}
	return true
}

// namespacePatternInScope is the pattern-level counterpart of
// namespaceInScope used for principals whose ServiceAccount namespace is a
// wildcard pattern.
func namespacePatternInScope(c *Constraint, namespacePattern string, ctx *Context) bool {
	if len(c.Match.Namespaces) > 0 {
		covered := false
		for _, allow := range c.Match.Namespaces {
			if patternsOverlap(allow, namespacePattern) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	for _, exclude := range c.Match.ExcludedNamespaces {
		if patternsOverlap(exclude, namespacePattern) {
			return false
		}
	}
	for _, exclude := range ctx.ConfigExcludedNamespaces {
		if patternsOverlap(exclude, namespacePattern) {
			return false
		}
	}
	return true
}

// constraintNamespaceInScope reports whether a concrete namespace is in the
// constraint's own match scope (allowlist plus the constraint's own
// exclusions), ignoring environment-wide Config signals.
func constraintNamespaceInScope(c *Constraint, namespace string) bool {
	if len(c.Match.Namespaces) > 0 {
		covered := false
		for _, pattern := range c.Match.Namespaces {
			if wildcardMatch(pattern, namespace) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	for _, pattern := range c.Match.ExcludedNamespaces {
		if wildcardMatch(pattern, namespace) {
			return false
		}
	}
	return true
}

// constraintNamespacePatternInScope is the pattern-level counterpart of
// constraintNamespaceInScope.
func constraintNamespacePatternInScope(c *Constraint, namespacePattern string) bool {
	if len(c.Match.Namespaces) > 0 {
		covered := false
		for _, allow := range c.Match.Namespaces {
			if patternsOverlap(allow, namespacePattern) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	for _, exclude := range c.Match.ExcludedNamespaces {
		if patternsOverlap(exclude, namespacePattern) {
			return false
		}
	}
	return true
}

// constraintScopeNamespaces returns the namespace patterns the constraint
// applies to, defaulting to the cluster-wide "*".
func constraintScopeNamespaces(c *Constraint) []string {
	if len(c.Match.Namespaces) > 0 {
		return append([]string(nil), c.Match.Namespaces...)
	}
	return []string{"*"}
}

// buildAffected expands match.kinds across the given namespace patterns into
// affected-resource records.
func buildAffected(c *Constraint, namespaces []string, principal, reason string) []AffectedResource {
	if len(namespaces) == 0 {
		namespaces = []string{"*"}
	}
	targets := c.Match.Targets()
	affected := make([]AffectedResource, 0, len(namespaces)*len(targets))
	for _, namespace := range namespaces {
		for _, target := range targets {
			affected = append(affected, AffectedResource{
				Group:     target.Group,
				Kind:      target.Kind,
				Namespace: namespace,
				Principal: principal,
				Reason:    reason,
			})
		}
	}
	return affected
}

// parseServiceAccountPrincipal splits a Kubernetes ServiceAccount username of
// the form system:serviceaccount:<namespace>:<name> into its namespace pattern.
// Non-ServiceAccount principals (users/groups) are cluster-wide ("*").
func parseServiceAccountPrincipal(principal string) (namespacePattern string, isServiceAccount bool) {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(principal, prefix) {
		return "*", false
	}
	rest := strings.TrimPrefix(principal, prefix)
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) != 2 || parts[0] == "" {
		return "*", true
	}
	return parts[0], true
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
