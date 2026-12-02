package main

import "strings"

func parseKeyValueLines(text string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, ";") {
			continue
		}
		sep := "="
		if i := strings.Index(ln, ":"); i > 0 && (strings.Index(ln, "=") < 0 || i < strings.Index(ln, "=")) {
			sep = ":"
		}
		parts := strings.SplitN(ln, sep, 2)
		if len(parts) == 2 {
			out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return out
}

type configRule struct {
	Key      string
	BadVals  []string
	GoodVals []string
	Sev      string
	Title    string
	Tech     string
	Detail   string
}

func auditConfigMap(src string, cfg map[string]string, rules []configRule) []detFinding {
	var fs []detFinding
	for _, r := range rules {
		v, ok := cfg[r.Key]
		if !ok {
			continue
		}
		low := strings.ToLower(v)
		bad := false
		for _, b := range r.BadVals {
			if strings.Contains(low, strings.ToLower(b)) {
				bad = true
				break
			}
		}
		if !bad && len(r.GoodVals) > 0 {
			good := false
			for _, g := range r.GoodVals {
				if strings.EqualFold(v, g) {
					good = true
					break
				}
			}
			if !good {
				bad = true
			}
		}
		if !bad {
			continue
		}
		fs = append(fs, detFinding{
			RuleID: "CFG-" + r.Key, Title: r.Title, Severity: r.Sev,
			Score: detSevWeight[strings.ToLower(r.Sev)], Tactic: "Defense Evasion",
			Technique: r.Tech, File: src, Evidence: r.Key + "=" + v,
			Detail: r.Detail, Fprint: fingerprint(r.Key, v),
		})
	}
	return fs
}
