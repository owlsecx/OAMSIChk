package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// DECODE
// ═══════════════════════════════════════════════════════════════

func decodeReport(blob, src string) *Report {
	r := newReport("Blob Decode / Entropy", src)
	raw := []byte(blob)
	h := shannonEntropy(raw)
	r.AddHL("Length", strconv.Itoa(len(raw))+" bytes")
	r.AddHL("Shannon entropy", fmt.Sprintf("%.3f bits/byte — %s", h, entropyGrade(h)))
	trimmed := strings.TrimSpace(blob)
	var rows [][]string
	if d, ok := tryBase64(trimmed); ok {
		rows = append(rows, []string{"base64", trunc(oneLine(d), 70)})
	}
	if d, ok := tryBase64UTF16(trimmed); ok {
		rows = append(rows, []string{"base64→UTF-16LE", trunc(oneLine(d), 70)})
	}
	if d, ok := hexDecodeStr(trimmed); ok {
		rows = append(rows, []string{"hex", trunc(oneLine(d), 70)})
	}
	if rot := rot13(trimmed); looksWordy(rot) && rot != trimmed {
		rows = append(rows, []string{"ROT13", trunc(oneLine(rot), 70)})
	}
	// single-byte XOR brute force — report the most-printable key
	if bestKey, bestOut, ok := xorBrute(raw); ok {
		rows = append(rows, []string{fmt.Sprintf("XOR 0x%02x", bestKey), trunc(oneLine(bestOut), 70)})
	}
	// PowerShell -EncodedCommand layers embedded in the blob
	for i, dec := range decodePSEncoded(blob) {
		rows = append(rows, []string{fmt.Sprintf("PS -enc #%d", i+1), trunc(oneLine(dec), 70)})
	}
	if len(rows) == 0 {
		r.Note("No layer decoded to printable text (plain text, encrypted, or an unknown encoding).")
	} else {
		r.SetTable([]string{"Layer", "Decoded (preview)"}, rows)
	}
	// scan the original + decoded candidates for evasion markers too
	var fs []detFinding
	fs = append(fs, scanReader(src, strings.NewReader(blob))...)
	for _, row := range rows {
		fs = append(fs, scanReader(src+"#"+row[0], strings.NewReader(row[1]))...)
	}
	for _, f := range convert(mergeFindings(fs)) {
		r.AddFinding(f)
	}
	return r
}

func xorBrute(data []byte) (byte, string, bool) {
	if len(data) == 0 {
		return 0, "", false
	}
	bestScore := -1.0
	var bestKey byte
	var best string
	for k := 1; k < 256; k++ {
		out := xorBytes(data, []byte{byte(k)})
		if !isMostlyPrintable(out) {
			continue
		}
		sc := printableScore(out)
		if sc > bestScore {
			bestScore, bestKey, best = sc, byte(k), string(out)
		}
	}
	return bestKey, best, bestScore >= 0
}

func printableScore(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if c == ' ' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

func looksWordy(s string) bool { return printableScore([]byte(s)) > 0.7 }

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

func countEncoded(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return len(decodePSEncoded(string(b)))
}

// ═══════════════════════════════════════════════════════════════
// NEW SECURITY FEATURE — PowerShell obfuscation scorer
//   Quantifies Invoke-Obfuscation-style evasion (token/ string/
//   encoding obfuscation) that defeats naive signature matching,
//   and raises the posture grade accordingly. Each technique is a
//   finding; the aggregate score estimates deobfuscation effort.
// ═══════════════════════════════════════════════════════════════

type obfRule struct {
	id, title, sev string
	re             *regexp.Regexp
	weight         int
	minHits        int
}

var obfRules = []obfRule{
	{"OBF-BACKTICK", "Backtick token obfuscation", "medium", regexp.MustCompile("`"), 15, 4},
	{"OBF-CHARCODE", "[char]/byte array construction", "medium", regexp.MustCompile(`(?i)\[char\]|\[byte\[\]\]|\[convert\]::to`), 15, 2},
	{"OBF-FORMAT", "Format-operator reordering ({1}{0} -f)", "high", regexp.MustCompile(`(?i)\{\d+\}\{\d+\}[\s\S]{0,40}?-f\s`), 20, 1},
	{"OBF-JOIN", "-join / -split assembly", "medium", regexp.MustCompile(`(?i)-join|-split`), 10, 2},
	{"OBF-CONCAT", "Heavy string concatenation", "low", regexp.MustCompile(`['"]\s*\+\s*['"]`), 10, 4},
	{"OBF-VAR", "${} / env-var indirection obfuscation", "low", regexp.MustCompile("\\$\\{[^}]*`[^}]*\\}|\\$\\{env:"), 10, 1},
	{"OBF-REFLECT", "Reflective .Invoke()/GetMethod", "high", regexp.MustCompile(`(?i)\.invoke\(|getmethod\(|\[reflection\.assembly\]`), 20, 1},
	{"OBF-COMPRESS", "Compression wrapper (gzip/deflate)", "high", regexp.MustCompile(`(?i)gzipstream|deflatestream|memorystream`), 20, 1},
	{"OBF-B64BLOB", "Large base64 blob", "medium", regexp.MustCompile(`[A-Za-z0-9+/]{120,}={0,2}`), 15, 1},
	{"OBF-IEXASM", "IEX over an assembled string", "high", regexp.MustCompile(`(?i)(iex|invoke-expression)\s*\(?\s*[\$\(]`), 20, 1},
}

func obfLabel(score int) string {
	switch {
	case score >= 70:
		return "heavily obfuscated"
	case score >= 40:
		return "obfuscated"
	case score >= 15:
		return "lightly obfuscated"
	default:
		return "clear"
	}
}

func obfuscationFindings(text, src string) ([]detFinding, int) {
	var fs []detFinding
	score := 0
	for _, rule := range obfRules {
		n := len(rule.re.FindAllStringIndex(text, -1))
		if n < rule.minHits {
			continue
		}
		score += rule.weight
		fs = append(fs, detFinding{RuleID: rule.id, Title: rule.title, Severity: rule.sev,
			Score: rule.weight, Tactic: "Defense Evasion", Technique: "T1027",
			File: src, Evidence: fmt.Sprintf("%d occurrence(s)", n),
			Detail:    "Obfuscation technique that hampers signature detection and review.",
			Detection: "Deobfuscate before analysis; alert on PowerShell obfuscation (script-block logging).",
			Fprint:    fingerprint(rule.id, src)})
	}
	if score > 100 {
		score = 100
	}
	if score >= 40 {
		fs = append(fs, detFinding{RuleID: "OBF-SCORE", Title: "High PowerShell obfuscation (" + obfLabel(score) + ")",
			Severity: "high", Score: score, Tactic: "Defense Evasion", Technique: "T1027",
			File: src, Evidence: fmt.Sprintf("aggregate score %d/100", score),
			Detail:    "Multiple obfuscation techniques combined — strongly indicative of malicious tradecraft.",
			Detection: "Treat as suspicious; capture deobfuscated script-block logs (Event ID 4104).",
			Fprint:    fingerprint("OBF-SCORE", src)})
	}
	return fs, score
}

func entropyGrade(h float64) string {
	switch {
	case h >= 7.5:
		return "very-high (packed/encrypted)"
	case h >= 6.5:
		return "high (compressed/encoded)"
	case h >= 5.0:
		return "moderate"
	case h >= 3.0:
		return "low"
	default:
		return "very-low (plain/structured)"
	}
}

func tryBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 8 || len(s)%4 != 0 {
		// try standard anyway with padding tolerance
	}
	for _, dec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := dec.DecodeString(s); err == nil && len(b) > 0 && isMostlyPrintable(b) {
			return string(b), true
		}
	}
	return "", false
}

func tryBase64UTF16(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) < 2 {
		return "", false
	}
	// strip UTF-16LE: take every other byte
	var out []byte
	for i := 0; i+1 < len(b); i += 2 {
		if b[i+1] == 0 {
			out = append(out, b[i])
		}
	}
	if len(out) > 0 && isMostlyPrintable(out) {
		return string(out), true
	}
	return "", false
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) > 0.85
}

func hexDecodeStr(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "0x", "")
	s = strings.ReplaceAll(s, " ", "")
	if len(s) == 0 || len(s)%2 != 0 {
		return "", false
	}
	b, err := hex.DecodeString(s)
	if err != nil || !isMostlyPrintable(b) {
		return "", false
	}
	return string(b), true
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func xorBytes(data, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[i%len(key)]
	}
	return out
}

func decodePSEncoded(src string) []string {
	re := regexp.MustCompile(`(?i)(?:-e(?:nc|ncodedcommand)?)\s+([A-Za-z0-9+/=]{16,})`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if d, ok := tryBase64UTF16(m[1]); ok {
			out = append(out, d)
		} else if d, ok := tryBase64(m[1]); ok {
			out = append(out, d)
		}
	}
	return out
}

func scanScriptWithDecode(path string) ([]detFinding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := string(b)
	fs := scanReader(filepath.Base(path), strings.NewReader(text))
	for i, dec := range decodePSEncoded(text) {
		name := fmt.Sprintf("%s#decoded-%d", filepath.Base(path), i+1)
		fs = append(fs, scanReader(name, strings.NewReader(dec))...)
	}
	// entropy note
	h := shannonEntropy(b)
	if h >= 6.5 {
		fs = append(fs, detFinding{
			RuleID: "EV-ENTROPY", Title: "High-entropy script content", Severity: "medium",
			Score: detSevWeight["medium"], Tactic: "Defense Evasion", Technique: "T1027",
			File: filepath.Base(path), Evidence: fmt.Sprintf("entropy=%.2f (%s)", h, entropyGrade(h)),
			Detail: "High entropy often indicates packed/encoded content.", Fprint: fingerprint("ent", path),
		})
	}
	return fs, nil
}
