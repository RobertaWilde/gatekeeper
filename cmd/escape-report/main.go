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

// Command escape-report statically analyzes Gatekeeper constraint YAML/JSON
// files for policy escape paths and prints the
// "policy -> escape condition -> affected resources" report table.
//
// Example:
//
//	go run ./cmd/escape-report -i pkg/escape/testdata/constraints.yaml
//	go run ./cmd/escape-report -i constraints.yaml --format json --strict
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/open-policy-agent/gatekeeper/v3/pkg/escape"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return fmt.Sprintf("%v", []string(*s))
}

func (s *stringSliceFlag) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("escape-report", flag.ContinueOnError)
	flags.SetOutput(stderr)

	input := flags.String("input", "", "path to constraint YAML/JSON file (multi-document and List supported); defaults to stdin")
	shortInput := flags.String("i", "", "alias for --input")
	format := flags.String("format", "markdown", "output format: markdown, text or json")
	gatekeeperNamespace := flags.String("gatekeeper-namespace", escape.DefaultGatekeeperNamespace, "namespace Gatekeeper runs in (drives the gatekeeper-admin ServiceAccount signature)")
	strict := flags.Bool("strict", false, "exit with status 1 when any escape path row is reported")

	var privilegedNamespaces stringSliceFlag
	var privilegedPrincipals stringSliceFlag
	var exemptionLabels stringSliceFlag
	var bypassAnnotations stringSliceFlag
	var configExclusions stringSliceFlag

	flags.Var(&privilegedNamespaces, "privileged-namespace", "privileged/platform namespace name or wildcard pattern (repeatable)")
	flags.Var(&privilegedPrincipals, "privileged-principal", "privileged user/group/ServiceAccount pattern, e.g. system:serviceaccount:kube-system:admin (repeatable)")
	flags.Var(&exemptionLabels, "exemption-label", "namespace exemption label key or pattern (repeatable; defaults to admission.gatekeeper.sh/ignore)")
	flags.Var(&bypassAnnotations, "bypass-annotation", "bypass annotation key or wildcard pattern (repeatable)")
	flags.Var(&configExclusions, "config-excluded-namespace", "Config spec.match.excludedNamespaces pattern (repeatable)")

	if err := flags.Parse(args); err != nil {
		return 2
	}

	reader := stdin
	inputPath := *input
	if inputPath == "" {
		inputPath = *shortInput
	}
	if inputPath != "" {
		file, err := os.Open(inputPath)
		if err != nil {
			fmt.Fprintf(stderr, "failed to open input %q: %v\n", inputPath, err)
			return 2
		}
		defer file.Close()
		reader = file
	}

	constraints, err := escape.LoadConstraints(reader)
	if err != nil {
		fmt.Fprintf(stderr, "failed to load constraints: %v\n", err)
		return 2
	}

	principals := append([]string{
		fmt.Sprintf("system:serviceaccount:%s:gatekeeper-admin", *gatekeeperNamespace),
	}, []string(privilegedPrincipals)...)

	options := []escape.Option{
		escape.WithGatekeeperNamespace(*gatekeeperNamespace),
		escape.WithPrivilegedPrincipals(principals...),
	}
	if len(privilegedNamespaces) > 0 {
		options = append(options, escape.WithPrivilegedNamespaces([]string(privilegedNamespaces)...))
	}
	if len(exemptionLabels) > 0 {
		options = append(options, escape.WithExemptionLabels([]string(exemptionLabels)...))
	}
	if len(bypassAnnotations) > 0 {
		options = append(options, escape.WithBypassAnnotations([]string(bypassAnnotations)...))
	}
	if len(configExclusions) > 0 {
		options = append(options, escape.WithConfigExcludedNamespaces([]string(configExclusions)...))
	}

	report := escape.Analyze(constraints, options...)

	switch *format {
	case "markdown":
		fmt.Fprint(stdout, report.MarkdownTable())
		fmt.Fprintln(stdout)
	case "text":
		fmt.Fprintln(stdout, report.TextTable())
	case "json":
		encoded, err := report.JSON()
		if err != nil {
			fmt.Fprintf(stderr, "failed to encode report: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(encoded))
	default:
		fmt.Fprintf(stderr, "unsupported format %q: want markdown, text or json\n", *format)
		return 2
	}

	fmt.Fprintf(stderr, "analyzed %d constraints: %d escape paths (%d critical, %d high) in %s\n",
		report.Constraints, report.Stats.Findings, report.Stats.Critical, report.Stats.High, report.Duration)

	if *strict && report.Stats.Findings > 0 {
		return 1
	}
	return 0
}
