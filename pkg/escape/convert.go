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

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// PolicyRefOf extracts a PolicyRef from an unstructured constraint.
func PolicyRefOf(object *unstructured.Unstructured) PolicyRef {
	if object == nil {
		return PolicyRef{}
	}
	gvk := object.GroupVersionKind()
	return PolicyRef{
		APIGroup:  gvk.Group,
		Kind:      object.GetKind(),
		Name:      object.GetName(),
		Namespace: object.GetNamespace(),
	}
}

// ConstraintFromUnstructured parses a loaded Gatekeeper constraint object into
// the analyzer's neutral model. Malformed optional fields are treated as
// absent so analysis never blocks constraint loading; type mismatches on the
// disabled flag are reported as an error because they usually indicate a wrong
// object shape.
func ConstraintFromUnstructured(object *unstructured.Unstructured) (*Constraint, error) {
	if object == nil {
		return nil, fmt.Errorf("cannot convert nil constraint")
	}
	constraint := &Constraint{
		Ref:         PolicyRefOf(object),
		Labels:      object.GetLabels(),
		Annotations: object.GetAnnotations(),
	}

	disabled, found, err := unstructured.NestedBool(object.Object, "spec", "disabled")
	if err != nil {
		return nil, fmt.Errorf("invalid spec.disabled on %s: %w", constraint.Ref, err)
	}
	constraint.Disabled = found && disabled

	matchMap, found, err := unstructured.NestedMap(object.Object, "spec", "match")
	if err != nil {
		return nil, fmt.Errorf("invalid spec.match on %s: %w", constraint.Ref, err)
	}
	if found {
		constraint.Match = parseMatch(matchMap)
	}
	return constraint, nil
}

func parseMatch(match map[string]interface{}) Match {
	return Match{
		Kinds:              parseKindMatchers(match["kinds"]),
		Namespaces:         toStringSlice(match["namespaces"]),
		ExcludedNamespaces: toStringSlice(match["excludedNamespaces"]),
		NamespaceSelector:  parseLabelSelector(match["namespaceSelector"]),
		LabelSelector:      parseLabelSelector(match["labelSelector"]),
	}
}

func parseKindMatchers(raw interface{}) []KindMatcher {
	items, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	matchers := make([]KindMatcher, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		matchers = append(matchers, KindMatcher{
			APIGroups: toStringSlice(entry["apiGroups"]),
			Kinds:     toStringSlice(entry["kinds"]),
		})
	}
	return matchers
}

func parseLabelSelector(raw interface{}) *LabelSelector {
	selectorMap, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	selector := &LabelSelector{
		MatchLabels:      toStringMap(selectorMap["matchLabels"]),
		MatchExpressions: parseLabelExpressions(selectorMap["matchExpressions"]),
	}
	if len(selector.MatchLabels) == 0 && len(selector.MatchExpressions) == 0 {
		return nil
	}
	return selector
}

func parseLabelExpressions(raw interface{}) []LabelExpression {
	items, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	expressions := make([]LabelExpression, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		expressions = append(expressions, LabelExpression{
			Key:      asString(entry["key"]),
			Operator: asString(entry["operator"]),
			Values:   toStringSlice(entry["values"]),
		})
	}
	return expressions
}

func toStringSlice(raw interface{}) []string {
	items, ok := raw.([]interface{})
	if !ok {
		if value := asString(raw); value != "" {
			return []string{value}
		}
		return nil
	}
	values := make([]string, 0, len(items))
	for _, item := range items {
		if value := asString(item); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func toStringMap(raw interface{}) map[string]string {
	rawMap, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	result := make(map[string]string, len(rawMap))
	for key, value := range rawMap {
		result[key] = asString(value)
	}
	return result
}

func asString(raw interface{}) string {
	if raw == nil {
		return ""
	}
	if value, ok := raw.(string); ok {
		return value
	}
	return fmt.Sprintf("%v", raw)
}
