// ============================================================
//
//	         OAMSIChk — AMSI / ETW / Evasion Detector
//	 Scan Script | Scan Files | Decode | Catalog | Sigma
//	   Offline script & marker analysis — detection only
//
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Version : 1.0.0  — Professional Edition
//	License : MIT
//	Go      : 1.21+  (standard library only)
//	Purpose : DEFENSIVE / blue-team. Scans PowerShell/scripts and
//	          files you already have for AMSI-bypass, ETW-patching
//	          and defense-evasion markers, decodes -EncodedCommand
//	          payloads, and maps every hit to MITRE ATT&CK. It
//	          reads data only — it patches or bypasses nothing.
//
//	Changelog v1.0.0
//	─────────────────────────────────────────────────────────
//	[NEW]  OWL Professional UI: cyan/magenta palette, ANSI
//	       Shadow banner, ◈ headers, ┌─ sections, help screen
//	[NEW]  Script scanner that decodes PowerShell -EncodedCommand
//	       layers and flags AMSI/ETW/defender-evasion markers
//	[NEW]  Generic file/dir marker scanner + IOC extraction
//	[NEW]  Blob decoder: Shannon entropy grade, base64 / base64-
//	       UTF16 / hex / ROT13 / single-byte-XOR recovery
//	[NEW]  Knowledge-base catalog of evasion techniques + search
//	[NEW]  Sigma-rule generator and ATT&CK coverage summary
//	[NEW]  Reports: TXT/JSON/Markdown/CSV/SARIF, clipboard,
//	       history, settings; full CLI mode (exit 3 on CRIT/HIGH)
//	[REM]  bespoke v1 UI / exporters (now shared OWL core)
//
// ============================================================
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// CLI MODE
// ═══════════════════════════════════════════════════════════════

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OAMSIChk [ACTION] [ARG] [OPTIONS]       (no arguments = interactive menu)")
	u.P("DEFENSIVE / blue-team: offline evasion detection; never patches AMSI/ETW or runs scripts.")
	u.H("Actions")
	u.F("--script FILE", "Scan a script, decoding -EncodedCommand")
	u.F("--scan PATH", "Scan a file or directory for markers")
	u.F("--decode DATA", "Entropy + multi-layer decode of a blob")
	u.F("--catalog [Q]", "List or search the evasion technique catalog")
	u.F("--sigma", "Emit a Sigma ruleset to stdout")
	u.F("--demo FILE", "Write a synthetic evasion sample")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --script/--scan: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		scan, decode, script, demo, saveFile string
		catalogQ                             string
		doCatalog, doSigma                   bool
		jsonOut, noCol, ver, help            bool
	)
	fs.StringVar(&scan, "scan", "", "")
	fs.StringVar(&decode, "decode", "", "")
	fs.StringVar(&script, "script", "", "")
	fs.BoolVar(&doCatalog, "catalog", false, "")
	fs.StringVar(&catalogQ, "query", "", "")
	fs.BoolVar(&doSigma, "sigma", false, "")
	fs.StringVar(&demo, "demo", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	strong := func(r *Report) int {
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case doSigma:
		fmt.Print(generateSigma())
		return 0
	case doCatalog:
		q := catalogQ
		if q == "" && len(pos) > 0 {
			q = pos[0]
		}
		if r, ok := catalogDetail(strings.ToUpper(q)); ok {
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		r := catalogReport(q)
		if jsonOut {
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		r.Print()
		return 0
	case decode != "":
		return cliFinish(decodeReport(decode, "cli-blob"), nil, jsonOut, saveFile)
	case script != "":
		pf, score, err := scanScriptFull(cleanPath(script))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(report("Script Evasion Scan", script, pf, func(r *Report) {
			r.AddHL("Obfuscation score", fmt.Sprintf("%d / 100 (%s)", score, obfLabel(score)))
		}))
	case demo != "":
		if err := os.WriteFile(cleanPath(demo), []byte(demoSample()), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Written", demo)
		return cliFinish(r, nil, jsonOut, saveFile)
	default:
		target := scan
		if target == "" && len(pos) > 0 {
			target = pos[0]
		}
		if target == "" {
			return cliFail("no input (try --script FILE, --scan PATH, --decode DATA or --catalog)")
		}
		r, _, err := scanTarget(cleanPath(target))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(r)
	}
}

// ── CLI helpers ─────────────────────────────────────────────────

// parseArgs parses flags placed anywhere on the command line (Go's flag
// package stops at the first positional value) and returns the positionals.
// Everything after a literal "--" is positional.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return append(pos, tail...), nil
}

func cliFail(msg string) int {
	fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+msg)
	fmt.Fprintln(os.Stderr, color("    Run '"+appName+" --help' for usage.", cDim))
	return 2
}

// cliFinish prints a report (text or JSON), logs it and optionally saves it.
func cliFinish(r *Report, err error, jsonOut bool, saveFile string) int {
	restoreTerminal()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, color("\n[!] Cancelled.", cOrange))
			return 130
		}
		fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+err.Error())
		return 1
	}
	if r == nil {
		return 0
	}
	if jsonOut {
		fmt.Println(r.JSON())
	} else if !r.SkipPrint {
		r.Print()
		fmt.Println()
	}
	logResult(r.Test, r.Target, r.Summary())
	if saveFile != "" {
		content := r.export(formatFromExt(saveFile))
		target := cleanPath(saveFile)
		err := os.MkdirAll(filepath.Dir(target), 0o755)
		if err == nil {
			err = os.WriteFile(target, []byte(content), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+"save failed: "+err.Error())
			return 1
		}
		if !jsonOut {
			okMsg("Saved → " + color(target, cCyan))
		}
	}
	if r.exitCode != 0 {
		return r.exitCode
	}
	return 0
}

type cliUsageWriter struct{}

func (cliUsageWriter) Title() {
	fmt.Println(color(fmt.Sprintf("%s v%s — %s", appName, appVersion, appTagline), cCyan+cBold))
	fmt.Println(color(appAuthor+"  │  "+appWebsite, cDim))
	fmt.Println()
}

func (cliUsageWriter) H(s string) { fmt.Println(); fmt.Println(color(s, cYellow+cBold)) }

func (cliUsageWriter) F(flag, desc string) {
	fmt.Printf("  %s %s\n", color(padRight(flag, 30), cGreen), color(desc, cWhite))
}

func (cliUsageWriter) E(s string) { fmt.Println("  " + color(s, cDim)) }

func (cliUsageWriter) P(s string) { fmt.Println(s) }

func main() {
	loadConfig()
	if len(os.Args) > 1 {
		os.Exit(cliMain(os.Args[1:]))
	}
	installSignals()
	defer restoreTerminal()
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(eofSignal); ok {
				fmt.Println(color("\n\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
				return
			}
			restoreTerminal()
			fmt.Println(color(fmt.Sprintf("\n  [✘] Fatal error: %v", rec), cRed))
			fmt.Println(string(debug.Stack()))
			os.Exit(1)
		}
	}()
	mainMenu()
}
