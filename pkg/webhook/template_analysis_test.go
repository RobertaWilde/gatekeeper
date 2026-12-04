package webhook

import (
	"context"
	"strings"
	"testing"

	"github.com/open-policy-agent/gatekeeper/v3/pkg/expansion"
	"github.com/open-policy-agent/gatekeeper/v3/pkg/mutation"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
	"sigs.k8s.io/yaml"
)

const suspiciousTemplateYAML = `
apiVersion: templates.gatekeeper.sh/v1beta1
kind: ConstraintTemplate
metadata:
  name: k8salwaystrue
spec:
  crd:
    spec:
      names:
        kind: K8sAlwaysTrue
  targets:
  - target: admission.k8s.gatekeeper.sh
    rego: |
      package k8salwaystrue
      violation[{"msg": msg}] {
        msg := "always fires"
      }
`

const cleanTemplateYAML = `
apiVersion: templates.gatekeeper.sh/v1beta1
kind: ConstraintTemplate
metadata:
  name: k8sforbiddenname
spec:
  crd:
    spec:
      names:
        kind: K8sForbiddenName
  targets:
  - target: admission.k8s.gatekeeper.sh
    rego: |
      package k8sforbiddenname
      violation[{"msg": msg}] {
        input.review.object.metadata.name == "forbidden"
        msg := "name is forbidden"
      }
`

func setTemplateAnalysisAction(t *testing.T, action string) {
	t.Helper()
	old := *templateAnalysisAction
	*templateAnalysisAction = action
	t.Cleanup(func() { *templateAnalysisAction = old })
}

func templateReview(t *testing.T, templateYAML string) *admission.Request {
	t.Helper()
	raw, err := yaml.YAMLToJSON([]byte(templateYAML))
	if err != nil {
		t.Fatalf("error parsing template yaml: %s", err)
	}
	return &admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Kind: metav1.GroupVersionKind{
				Group:   "templates.gatekeeper.sh",
				Version: "v1beta1",
				Kind:    "ConstraintTemplate",
			},
			Operation: admissionv1.Create,
			Name:      "template",
			Object:    runtime.RawExtension{Raw: raw},
		},
	}
}

func TestTemplateAnalysisDeny(t *testing.T) {
	setTemplateAnalysisAction(t, templateAnalysisDeny)

	opa, err := makeOpaClient()
	if err != nil {
		t.Fatalf("could not initialize OPA: %s", err)
	}
	handler := validationHandler{
		opa:             opa,
		expansionSystem: expansion.NewSystem(mutation.NewSystem(mutation.SystemOpts{})),
		webhookHandler:  webhookHandler{},
		log:             log,
	}

	t.Run("suspicious template is rejected with reasons", func(t *testing.T) {
		userErr, err := handler.validateGatekeeperResources(context.Background(), templateReview(t, suspiciousTemplateYAML))
		if err == nil {
			t.Fatal("expected suspicious template to be rejected, got nil error")
		}
		if !userErr {
			t.Errorf("expected user error, got internal error: %v", err)
		}
		if !strings.Contains(err.Error(), "static analysis") {
			t.Errorf("error does not mention static analysis: %v", err)
		}
	})

	t.Run("clean template is accepted", func(t *testing.T) {
		_, err := handler.validateGatekeeperResources(context.Background(), templateReview(t, cleanTemplateYAML))
		if err != nil {
			t.Errorf("expected clean template to be accepted, got: %v", err)
		}
	})
}

func TestTemplateAnalysisWarn(t *testing.T) {
	setTemplateAnalysisAction(t, templateAnalysisWarn)
	handler := validationHandler{log: log}

	t.Run("suspicious template produces warnings with reasons", func(t *testing.T) {
		warnings := handler.templateAnalysisWarnings(templateReview(t, suspiciousTemplateYAML))
		if len(warnings) == 0 {
			t.Fatal("expected warnings for suspicious template, got none")
		}
		for _, warning := range warnings {
			if !strings.Contains(warning, "static analysis") {
				t.Errorf("warning does not mention static analysis: %q", warning)
			}
		}
	})

	t.Run("clean template produces no warnings", func(t *testing.T) {
		if warnings := handler.templateAnalysisWarnings(templateReview(t, cleanTemplateYAML)); len(warnings) != 0 {
			t.Errorf("expected no warnings for clean template, got: %v", warnings)
		}
	})

	t.Run("non-template resources produce no warnings", func(t *testing.T) {
		review := &admission.Request{
			AdmissionRequest: admissionv1.AdmissionRequest{
				Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
				Operation: admissionv1.Create,
			},
		}
		if warnings := handler.templateAnalysisWarnings(review); len(warnings) != 0 {
			t.Errorf("expected no warnings for non-template resource, got: %v", warnings)
		}
	})
}

func TestTemplateAnalysisOff(t *testing.T) {
	setTemplateAnalysisAction(t, templateAnalysisOff)
	handler := validationHandler{log: log}

	if warnings := handler.templateAnalysisWarnings(templateReview(t, suspiciousTemplateYAML)); len(warnings) != 0 {
		t.Errorf("expected no warnings when analysis is off, got: %v", warnings)
	}
}

func TestTemplateAnalysisModeDefaultsToWarn(t *testing.T) {
	setTemplateAnalysisAction(t, "bogus")
	if got := templateAnalysisMode(); got != templateAnalysisWarn {
		t.Errorf("templateAnalysisMode() = %q, want %q for unrecognized values", got, templateAnalysisWarn)
	}
}
