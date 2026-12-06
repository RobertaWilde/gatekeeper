# pkg/escape — Policy Escape Path Static Analysis

`pkg/escape` statically detects **policy escape paths** in loaded Gatekeeper
constraints and reports them as a three-column table:

| 策略 Policy | 逃逸条件 Escape Condition | 受影响资源 Affected Resources |
| --- | --- | --- |
| `K8sRequiredLabels/require-labels` | `[high/wildcard-namespace] spec.match.excludedNamespaces = ["kube-*"]` | `Pod@ns=kube-system; Deployment@ns=kube-system; ...` |

The analyzer runs **at constraint load time** from
`pkg/controller/constraint/constraint_controller.go`
(`cacheConstraint` → `ReconcileConstraint.analyzeEscapePaths`). Each loaded
constraint is analyzed when it is added/updated in the constraint client; the
rows are logged as a Markdown table and retained in a thread-safe
`escape.Analyzer` snapshot. Deleted constraints have their rows removed.

## Detected escape conditions

| Condition type | Detector | What it finds |
| --- | --- | --- |
| `policy-disabled` | `disabled-policy` | `spec.disabled: true` — the constraint enforces nothing; its whole match surface is unprotected. |
| `wildcard-namespace` | `namespace-exclusion-wildcard` | Wildcard entries in `spec.match.excludedNamespaces`, including `["*"]` (total bypass) and prefixes such as `kube-*` that reach `kube-system`/`kube-public`/`kube-node-lease`. |
| `privileged-namespace` | `namespace-exclusion-exact`, `namespace-scope-gap` | Exact exclusion of a privileged namespace, or a `spec.match.namespaces` allowlist (e.g. `app-*`) that does not cover `kube-system`, `kube-public`, `kube-node-lease` or the Gatekeeper namespace. |
| `config-namespace-exclusion` | `config-namespace-exclusion` | `Config.spec.match.excludedNamespaces` patterns (fed from the controller's process excluder for the `webhook` process) that skip enforcement cluster-wide. |
| `exemption-label` | `exemption-label` | Namespaces carrying `admission.gatekeeper.sh/ignore`. Matching is **presence based**: a label with an empty value (`"admission.gatekeeper.sh/ignore": ""`) is still an exemption because the webhook `namespaceSelector` excludes namespaces where the key `DoesNotExist`. |
| `bypass-annotation` | `bypass-annotation` | Constraint or namespace annotations matching configurable bypass signatures (default `gatekeeper.sh/bypass`, `gatekeeper.sh/skip`, `*bypass*`, `*skip-admission*`). |
| `privileged-principal` | `privileged-principal` | Privileged users/groups/ServiceAccounts whose requests can traverse the policy scope. The built-in `system:serviceaccount:<gatekeeper-namespace>:gatekeeper-admin` is flagged critical because the admission handler explicitly allows it (`Gatekeeper does not self-manage`). Additional principals are supplied via options/CLI flags. |

Namespace glob semantics reuse `pkg/wildcard`, so detection matches the actual
Gatekeeper matching behavior (front/end `*` globs).

## Go API

```go
import "github.com/open-policy-agent/gatekeeper/v3/pkg/escape"

// Batch analysis (CLI, tests, audits).
report := escape.Analyze(constraints,
    escape.WithGatekeeperNamespace("gatekeeper-system"),
    escape.WithPrivilegedPrincipals("system:serviceaccount:kube-system:privileged-admin"),
    escape.WithNamespaceInventory(escape.NamespaceInfo{
        Name:   "kube-system",
        Labels: map[string]string{escape.IgnoreLabelKey: ""}, // empty value still exempts
    }),
    escape.WithConfigExcludedNamespaces("kube-*"),
)
fmt.Print(report.MarkdownTable())

// Load-time incremental analysis used by the constraint controller.
analyzer := escape.NewAnalyzer(escape.WithGatekeeperNamespace(util.GetNamespace()))
rows, _ := analyzer.ObserveUnstructured(constraintObj)
snapshot := analyzer.Snapshot() // full policy table across loaded constraints
```

`Report` exposes structured `Rows` (each row is a `PolicyRef` +
`EscapeCondition` + `[]AffectedResource`), `Table()`, `MarkdownTable()`,
`TextTable()` and `JSON()`.

## CLI

```bash
go run ./cmd/escape-report -i pkg/escape/testdata/constraints.yaml
go run ./cmd/escape-report -i constraints.yaml --format json \
    --privileged-principal 'system:serviceaccount:kube-system:admin' \
    --config-excluded-namespace 'kube-*' --strict
```

`--strict` exits non-zero when any escape path is reported, suitable for CI
gates. The bundled `testdata/constraints.yaml` exercises every required
boundary.

## Performance

The hot path is pure string/slice matching with no API calls or reflection in
the detector loop. `TestPerformance_1000ConstraintsUnderOneSecond` enforces the
1 s threshold for 1000 constraints; `BenchmarkAnalyze1000Constraints` measures
roughly 10 ms per 1000 constraints on a standard CI laptop (see
`go test ./pkg/escape/ -bench=BenchmarkAnalyze1000Constraints -run=^$`).

## Tests

```bash
go test ./pkg/escape/... -count=1
go test ./pkg/controller/constraint/ -run TestEscapeReportHook -count=1
```

Boundary coverage is explicit: wildcard namespaces (`*` and `kube-*` plus an
`app-*` allowlist gap), a privileged ServiceAccount, an exemption label with
an empty value, and a disabled policy (`spec.disabled: true`).
