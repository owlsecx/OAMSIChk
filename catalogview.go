package main

import (
	"strconv"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// CATALOG / SIGMA
// ═══════════════════════════════════════════════════════════════

func catalogReport(query string) *Report {
	var entries []CatalogEntry
	if query == "" {
		entries = append(entries, catalog...)
	} else {
		entries = searchCatalog(query)
	}
	r := newReport("Evasion Technique Catalog", firstNonEmpty(query, "all"))
	r.AddHL("Entries", strconv.Itoa(len(entries)))
	r.Add("Categories", strconv.Itoa(len(categories())))
	r.Add("Platforms", strconv.Itoa(len(platforms())))
	var rows [][]string
	for i, e := range entries {
		if i >= CFG.Rows {
			break
		}
		rows = append(rows, []string{e.ID, trunc(e.Name, 22), trunc(e.Category, 16), e.Technique, color(strings.ToUpper(e.Severity), sevColor(strings.ToUpper(e.Severity)))})
	}
	table([]string{"ID", "Name", "Category", "ATT&CK", "Severity"}, rows, nil)
	r.SkipPrint = true
	return r
}

func catalogDetail(id string) (*Report, bool) {
	e, ok := catalogByID(id)
	if !ok {
		return nil, false
	}
	r := newReport("Catalog Entry", e.ID)
	r.Add("Name", e.Name)
	r.Add("Category", e.Category)
	r.Add("Platform", e.Platform)
	r.Add("Tactic", e.Tactic)
	r.Add("Technique", e.Technique)
	r.AddHL("Severity", strings.ToUpper(e.Severity))
	var b strings.Builder
	b.WriteString(e.Summary + "\n\n" + e.Detail + "\n")
	if len(e.Markers) > 0 {
		b.WriteString("\nMarkers:\n")
		for _, m := range e.Markers {
			b.WriteString("  • " + m + "\n")
		}
	}
	if len(e.Detection) > 0 {
		b.WriteString("\nDetection:\n")
		for _, d := range e.Detection {
			b.WriteString("  → " + d + "\n")
		}
	}
	if len(e.Refs) > 0 {
		b.WriteString("\nReferences: " + strings.Join(e.Refs, ", ") + "\n")
	}
	r.Body = b.String()
	return r, true
}
