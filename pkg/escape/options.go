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

const (
	// DefaultGatekeeperNamespace is used when POD_NAMESPACE is unset; it
	// matches pkg/util.GetNamespace.
	DefaultGatekeeperNamespace = "gatekeeper-system"
	// IgnoreLabelKey is the namespace label that the Gatekeeper webhook
	// configuration excludes via a DoesNotExist namespaceSelector expression.
	IgnoreLabelKey = "admission.gatekeeper.sh/ignore"
)

// defaultPrivilegedNamespaces are the platform namespaces that commonly host
// privileged control-plane components and are the first place an attacker or
// privileged workload would look to bypass a namespace-scoped policy.
var defaultPrivilegedNamespaces = []string{
	"kube-system",
	"kube-public",
	"kube-node-lease",
	DefaultGatekeeperNamespace,
}

// defaultBypassAnnotationPatterns are annotation key signatures that flag a
// deliberate bypass/skip marker. Matching uses pkg/wildcard glob semantics,
// so "*bypass*" matches any key containing "bypass".
var defaultBypassAnnotationPatterns = []string{
	"gatekeeper.sh/bypass",
	"gatekeeper.sh/skip",
	"*bypass*",
	"*skip-admission*",
}

// DefaultContext returns the built-in detection context grounded in the
// bypass paths that exist in Gatekeeper itself:
//   - the gatekeeper-admin ServiceAccount is allow-listed in the admission
//     handler ("Gatekeeper does not self-manage");
//   - the admission webhooks exclude namespaces carrying the ignore label
//     and the Gatekeeper namespace;
//   - kube-* platform namespaces are treated as privileged.
func DefaultContext() Context {
	return Context{
		GatekeeperNamespace:  DefaultGatekeeperNamespace,
		PrivilegedNamespaces: append([]string(nil), defaultPrivilegedNamespaces...),
		// The built-in gatekeeper-admin ServiceAccount signature is injected by
		// normalizeContext so it follows the configured Gatekeeper namespace.
		ExemptionLabels:   []string{IgnoreLabelKey},
		BypassAnnotations: append([]string(nil), defaultBypassAnnotationPatterns...),
	}
}

// Options configures an Analyzer or a one-shot Analyze run.
type Options struct {
	Context Context
}

// Option mutates Options.
type Option func(*Options)

// WithContext replaces the whole detection context. Empty slices are filled
// with built-in defaults during normalization.
func WithContext(ctx Context) Option { //nolint:gocritic // Context is a read-only configuration value object supplied by callers.
	return func(o *Options) {
		o.Context = ctx
	}
}

// WithGatekeeperNamespace sets the namespace used for the built-in
// gatekeeper-admin ServiceAccount signature.
func WithGatekeeperNamespace(namespace string) Option {
	return func(o *Options) {
		o.Context.GatekeeperNamespace = namespace
	}
}

// WithPrivilegedNamespaces appends privileged namespace names/patterns.
func WithPrivilegedNamespaces(namespaces ...string) Option {
	return func(o *Options) {
		o.Context.PrivilegedNamespaces = append(o.Context.PrivilegedNamespaces, namespaces...)
	}
}

// WithNamespaceInventory sets the cluster namespace inventory used to resolve
// labels, annotations and wildcard patterns.
func WithNamespaceInventory(namespaces ...NamespaceInfo) Option {
	return func(o *Options) {
		o.Context.Namespaces = append(o.Context.Namespaces, namespaces...)
	}
}

// WithPrivilegedPrincipals appends privileged subject patterns.
func WithPrivilegedPrincipals(principals ...string) Option {
	return func(o *Options) {
		o.Context.PrivilegedPrincipals = append(o.Context.PrivilegedPrincipals, principals...)
	}
}

// WithExemptionLabels appends exemption label keys.
func WithExemptionLabels(keys ...string) Option {
	return func(o *Options) {
		o.Context.ExemptionLabels = append(o.Context.ExemptionLabels, keys...)
	}
}

// WithBypassAnnotations appends bypass annotation key patterns.
func WithBypassAnnotations(patterns ...string) Option {
	return func(o *Options) {
		o.Context.BypassAnnotations = append(o.Context.BypassAnnotations, patterns...)
	}
}

// WithConfigExcludedNamespaces appends Config excluded namespace patterns.
func WithConfigExcludedNamespaces(patterns ...string) Option {
	return func(o *Options) {
		o.Context.ConfigExcludedNamespaces = append(o.Context.ConfigExcludedNamespaces, patterns...)
	}
}

// resolveOptions builds the effective options: start from DefaultContext so
// the built-in signatures are always present, apply the caller options, then
// normalize empty fields to defaults.
func resolveOptions(opts ...Option) Options {
	resolved := Options{Context: DefaultContext()}
	for _, opt := range opts {
		opt(&resolved)
	}
	normalizeContext(&resolved.Context)
	return resolved
}

// normalizeContext fills zero-value fields with the built-in catalog while
// preserving explicitly supplied lists (including an empty non-nil list is
// indistinguishable from nil here; callers that want an empty catalog can use
// WithContext with a fully populated Context and then clear fields).
func normalizeContext(ctx *Context) {
	if ctx.GatekeeperNamespace == "" {
		ctx.GatekeeperNamespace = DefaultGatekeeperNamespace
	}
	if len(ctx.PrivilegedNamespaces) == 0 {
		ctx.PrivilegedNamespaces = append([]string(nil), defaultPrivilegedNamespaces...)
	}
	if len(ctx.PrivilegedPrincipals) == 0 {
		ctx.PrivilegedPrincipals = []string{
			"system:serviceaccount:" + ctx.GatekeeperNamespace + ":gatekeeper-admin",
		}
	}
	if len(ctx.ExemptionLabels) == 0 {
		ctx.ExemptionLabels = []string{IgnoreLabelKey}
	}
	if len(ctx.BypassAnnotations) == 0 {
		ctx.BypassAnnotations = append([]string(nil), defaultBypassAnnotationPatterns...)
	}
}
