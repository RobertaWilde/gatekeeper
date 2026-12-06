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
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// maxAffectedInCell bounds the number of affected-resource entries rendered in
// a table cell; the full list remains available in Report.Rows as structured
// data.
const maxAffectedInCell = 8

// BuildReport assembles a sorted, summarized report from raw rows.
func BuildReport(constraints int, rows []Row, duration time.Duration) *Report {
	sorted := append([]Row(nil), rows...)
	sortRows(sorted)

	stats := ReportStats{
		Findings:   len(sorted),
		ByType:     make(map[ConditionType]int),
		ByDetector: make(map[string]int),
	}
	for index := range sorted {
		row := &sorted[index]
		stats.ByType[row.Condition.Type]++
		stats.ByDetector[row.Detector]++
		switch row.Severity {
		case SeverityCritical:
			stats.Critical++
		case SeverityHigh:
			stats.High++
		}
	}

	return &Report{
		GeneratedAt: time.Now().UTC(),
		Duration:    duration,
		Constraints: constraints,
		Rows:        sorted,
		Stats:       stats,
	}
}

func sortRows(rows []Row) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if left, right := a.Policy.String(), b.Policy.String(); left != right {
			return left < right
		}
		if a.Detector != b.Detector {
			return a.Detector < b.Detector
		}
		if a.Condition.Type != b.Condition.Type {
			return a.Condition.Type < b.Condition.Type
		}
		if a.Condition.Signal != b.Condition.Signal {
			return a.Condition.Signal < b.Condition.Signal
		}
		return affectedSignature(a.AffectedResources) < affectedSignature(b.AffectedResources)
	})
}

func affectedSignature(resources []AffectedResource) string {
	parts := make([]string, 0, len(resources))
	for _, resource := range resources {
		parts = append(parts, fmt.Sprintf("%s/%s/%s/%s", resource.Group, resource.Kind, resource.Namespace, resource.Principal))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

// RowsForPolicy returns all rows for the given policy reference string
// ("Kind/Name").
func (r *Report) RowsForPolicy(policy string) []Row {
	if r == nil {
		return nil
	}
	var rows []Row
	for index := range r.Rows {
		if r.Rows[index].Policy.String() == policy {
			rows = append(rows, r.Rows[index])
		}
	}
	return rows
}

// Table converts the report into the required
// "policy -> escape condition -> affected resources" three-column table.
func (r *Report) Table() *Table {
	table := &Table{
		Headers: [3]string{TableHeaderPolicy, TableHeaderCondition, TableHeaderResources},
		Rows:    make([][3]string, 0, len(r.Rows)),
	}
	for index := range r.Rows {
		row := &r.Rows[index]
		table.Rows = append(table.Rows, [3]string{
			row.Policy.String(),
			conditionCell(row),
			AffectedResourcesCell(row.AffectedResources),
		})
	}
	return table
}

// MarkdownTable renders the three-column table as a Markdown table.
func (r *Report) MarkdownTable() string {
	if r == nil || len(r.Rows) == 0 {
		return "| " + TableHeaderPolicy + " | " + TableHeaderCondition + " | " + TableHeaderResources + " |\n| --- | --- | --- |\n| _no escape paths detected_ | | |"
	}
	table := r.Table()
	var builder strings.Builder
	builder.WriteString("| " + escapeMarkdownCell(table.Headers[0]) + " | " +
		escapeMarkdownCell(table.Headers[1]) + " | " + escapeMarkdownCell(table.Headers[2]) + " |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, row := range table.Rows {
		builder.WriteString("| " + escapeMarkdownCell(row[0]) + " | " +
			escapeMarkdownCell(row[1]) + " | " + escapeMarkdownCell(row[2]) + " |\n")
	}
	return builder.String()
}

// MarkdownTableForRows renders a Markdown table for an ad-hoc row set (for
// example the rows produced while loading a single constraint).
func MarkdownTableForRows(rows []Row) string {
	return BuildReport(0, rows, 0).MarkdownTable()
}

// TextTable renders the three-column table as a padded plain-text table.
func (r *Report) TextTable() string {
	table := r.Table()
	var builder strings.Builder
	writer := tabwriter.NewWriter(&builder, 0, 0, 2, ' ', 0)
	fmt.Fprintf(writer, "%s\t%s\t%s\n", table.Headers[0], table.Headers[1], table.Headers[2])
	for _, row := range table.Rows {
		fmt.Fprintf(writer, "%s\t%s\t%s\n", row[0], row[1], row[2])
	}
	_ = writer.Flush()
	return strings.TrimRight(builder.String(), "\n")
}

// JSON serializes the full report as indented JSON.
func (r *Report) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

func conditionCell(row *Row) string {
	return fmt.Sprintf("[%s/%s] %s", row.Severity, row.Condition.Type, row.Condition.Signal)
}

// AffectedResourcesCell renders affected resources as a compact, deduplicated
// one-line cell.
func AffectedResourcesCell(resources []AffectedResource) string {
	if len(resources) == 0 {
		return "*"
	}
	seen := make(map[string]bool)
	parts := make([]string, 0, len(resources))
	for index := range resources {
		part := formatAffectedResource(&resources[index])
		if seen[part] {
			continue
		}
		seen[part] = true
		parts = append(parts, part)
	}
	if len(parts) > maxAffectedInCell {
		parts = append(parts[:maxAffectedInCell], fmt.Sprintf("(+%d more)", len(parts)-maxAffectedInCell))
	}
	return strings.Join(parts, "; ")
}

func formatAffectedResource(resource *AffectedResource) string {
	if resource.Principal != "" {
		scope := resource.Namespace
		if scope == "" {
			scope = "*"
		}
		return fmt.Sprintf("principal=%s@ns=%s", resource.Principal, scope)
	}
	group := resource.Group
	if group == "" {
		group = "*"
	}
	kind := resource.Kind
	if kind == "" {
		kind = "*"
	}
	namespace := resource.Namespace
	if namespace == "" {
		namespace = "*"
	}
	if group == "*" {
		return fmt.Sprintf("%s@ns=%s", kind, namespace)
	}
	return fmt.Sprintf("%s/%s@ns=%s", group, kind, namespace)
}

func escapeMarkdownCell(cell string) string {
	cell = strings.ReplaceAll(cell, "|", "\\|")
	cell = strings.ReplaceAll(cell, "\n", " ")
	cell = strings.ReplaceAll(cell, "\r", "")
	return cell
}
