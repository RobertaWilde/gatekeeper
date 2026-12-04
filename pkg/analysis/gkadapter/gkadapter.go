// Package gkadapter adapts Gatekeeper ConstraintTemplates to the generic
// analysis targets consumed by pkg/analysis.
package gkadapter

import (
	"github.com/open-policy-agent/frameworks/constraint/pkg/core/templates"
	"github.com/open-policy-agent/gatekeeper/v3/pkg/analysis"
	pSchema "github.com/open-policy-agent/gatekeeper/v3/pkg/drivers/k8scel/schema"
)

// FromConstraintTemplate extracts the analyzable policy source (Rego and CEL
// validation expressions) of every target of a ConstraintTemplate.
func FromConstraintTemplate(ct *templates.ConstraintTemplate) []analysis.Target {
	targets := make([]analysis.Target, 0, len(ct.Spec.Targets))
	for _, t := range ct.Spec.Targets {
		target := analysis.Target{
			Name: t.Target,
			Rego: t.Rego,
		}
		for _, code := range t.Code {
			if code.Engine != pSchema.Name {
				continue
			}
			source, err := pSchema.GetSource(code)
			if err != nil || source == nil {
				continue
			}
			for _, validation := range source.Validations {
				target.CEL = append(target.CEL, validation.Expression)
			}
		}
		targets = append(targets, target)
	}
	return targets
}
