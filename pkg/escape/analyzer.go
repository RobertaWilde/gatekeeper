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
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Analyze runs the escape-path detectors over a batch of constraints and
// returns the sorted report table. It is the fast path used by CLI, tests and
// benchmarks: no Kubernetes API access, no reflection-heavy conversion beyond
// what the caller already provides.
func Analyze(constraints []*Constraint, opts ...Option) *Report {
	start := time.Now()
	resolved := resolveOptions(opts...)
	rows := make([]Row, 0, len(constraints)*2)
	for _, constraint := range constraints {
		rows = append(rows, analyzeConstraint(constraint, &resolved.Context)...)
	}
	return BuildReport(len(constraints), rows, time.Since(start))
}

// AnalyzeUnstructured is the convenience entry point for Gatekeeper's
// constraint controller, which holds constraints as *unstructured.Unstructured.
func AnalyzeUnstructured(objects []*unstructured.Unstructured, opts ...Option) (*Report, error) {
	constraints := make([]*Constraint, 0, len(objects))
	for _, object := range objects {
		constraint, err := ConstraintFromUnstructured(object)
		if err != nil {
			return nil, err
		}
		constraints = append(constraints, constraint)
	}
	return Analyze(constraints, opts...), nil
}

// Analyzer is a stateful, concurrency-safe analyzer intended to be invoked at
// constraint load time. It keeps the latest rows per loaded constraint so a
// caller can snapshot the aggregate policy table at any moment.
type Analyzer struct {
	mu    sync.RWMutex
	opts  Options
	store map[string][]Row
}

// NewAnalyzer creates an Analyzer with the given options.
func NewAnalyzer(opts ...Option) *Analyzer {
	return &Analyzer{
		opts:  resolveOptions(opts...),
		store: make(map[string][]Row),
	}
}

var (
	defaultAnalyzerOnce sync.Once
	defaultAnalyzer     *Analyzer
)

// DefaultAnalyzer returns the process-wide analyzer used by the constraint
// controller when no dedicated analyzer is injected.
func DefaultAnalyzer() *Analyzer {
	defaultAnalyzerOnce.Do(func() {
		defaultAnalyzer = NewAnalyzer()
	})
	return defaultAnalyzer
}

// Context returns a copy of the active detection context.
func (a *Analyzer) Context() Context {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.opts.Context
}

// UpdateContext replaces the detection context and normalizes defaults.
func (a *Analyzer) UpdateContext(ctx Context) { //nolint:gocritic // Context is a read-only configuration value object passed by callers.
	normalizeContext(&ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opts.Context = ctx
}

// UpdateConfigExcludedNamespaces updates only the Config exclusion patterns,
// preserving the rest of the context.
func (a *Analyzer) UpdateConfigExcludedNamespaces(patterns []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opts.Context.ConfigExcludedNamespaces = append([]string(nil), patterns...)
}

// Observe analyzes one neutral constraint, replaces any previously stored
// rows for the same policy and returns the new rows.
func (a *Analyzer) Observe(constraint *Constraint) []Row {
	if constraint == nil {
		return nil
	}
	a.mu.RLock()
	ctx := a.opts.Context
	a.mu.RUnlock()

	rows := analyzeConstraint(constraint, &ctx)

	a.mu.Lock()
	a.store[constraint.Ref.Key()] = rows
	a.mu.Unlock()
	return rows
}

// ObserveUnstructured converts and observes a loaded Gatekeeper constraint.
func (a *Analyzer) ObserveUnstructured(object *unstructured.Unstructured) ([]Row, error) {
	constraint, err := ConstraintFromUnstructured(object)
	if err != nil {
		return nil, err
	}
	return a.Observe(constraint), nil
}

// Remove drops the rows stored for a deleted constraint.
func (a *Analyzer) Remove(ref PolicyRef) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.store, ref.Key())
}

// Snapshot returns the aggregate report table for all currently loaded
// constraints.
func (a *Analyzer) Snapshot() *Report {
	a.mu.RLock()
	stored := make(map[string][]Row, len(a.store))
	for key, rows := range a.store {
		stored[key] = append([]Row(nil), rows...)
	}
	constraints := len(a.store)
	a.mu.RUnlock()

	var rows []Row
	for _, policyRows := range stored {
		rows = append(rows, policyRows...)
	}
	return BuildReport(constraints, rows, 0)
}
