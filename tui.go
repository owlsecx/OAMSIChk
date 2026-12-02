package main

import (
	"context"
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// INTERACTIVE MODULES
// ═══════════════════════════════════════════════════════════════

func moduleScan(ctx context.Context) {
	printHeader("Scan Target for C2 Indicators")
	hintMsg("Point at a file or a directory; OC2 reads it offline and maps hits to ATT&CK.")
	p := askFile("File or directory to scan")
	r, n, err := scanTarget(p)
	if !handleErr(err) {
		return
	}
	okMsg(fmt.Sprintf("Scanned %d file(s), %d finding(s)", n, len(r.Findings)))
	finishReport(r)
}

func moduleDecode(ctx context.Context) {
	printHeader("Decode / Entropy Analysis")
	hintMsg("Paste an encoded blob (base64 / hex / XOR / ROT13). Finish with an empty line.")
	blob := askMultiline("Encoded data")
	if strings.TrimSpace(blob) == "" {
		warnMsg("Nothing to decode.")
		return
	}
	finishReport(decodeReport(blob, "pasted-blob"))
}

func moduleScript(ctx context.Context) {
	printHeader("Scan Script (decode -EncodedCommand)")
	hintMsg("Point at a .ps1/.bat/.vbs/.cmd; OAMSIChk decodes -enc layers, flags evasion & scores obfuscation.")
	p := askFile("Script file")
	fs, score, err := scanScriptFull(p)
	if !handleErr(err) {
		return
	}
	r := report("Script Evasion Scan", p, fs, func(r *Report) {
		r.Add("Signatures", strconv.Itoa(countMarkers()))
		r.Add("Decoded layers", strconv.Itoa(countEncoded(p)))
		r.AddHL("Obfuscation score", fmt.Sprintf("%d / 100 (%s)", score, obfLabel(score)))
	})
	finishReport(r)
}

func moduleCatalog(ctx context.Context) {
	printHeader("Evasion Technique Catalog")
	q := ask("Search (blank = list all, or an ID like C2-xxx for detail)")
	if q != "" {
		if r, ok := catalogDetail(strings.ToUpper(q)); ok {
			finishReport(r)
			return
		}
	}
	r := catalogReport(q)
	r.Print()
	finishReport(r)
}

func moduleSigma(ctx context.Context) {
	printHeader("Generate Sigma Rules")
	data := []byte(generateSigma())
	section("ATT&CK Coverage")
	fmt.Println(attackCoverageText())
	p := saveToLocation(data, "oamsichk_sigma.yml")
	if p != "" {
		logResult("Generate Sigma", p, "sigma ruleset from C2 catalog")
	}
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate & Scan Demo Sample")
	data := []byte(demoSample())
	p := saveToLocation(data, "oamsichk_demo_sample.ps1")
	if p == "" {
		return
	}
	logResult("Generate Demo", p, "synthetic C2 sample")
	if askYN("Scan it now?", true) {
		r, n, err := scanTarget(p)
		if !handleErr(err) {
			return
		}
		okMsg(fmt.Sprintf("Scanned %d file(s), %d finding(s)", n, len(r.Findings)))
		finishReport(r)
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Scan Script", "Decode -enc & flag AMSI/ETW/evasion", moduleScript},
		{"2", cGreen, "Scan Files", "File/dir → evasion markers + IOCs", moduleScan},
		{"3", cGreen, "Decode Blob", "Entropy + base64/hex/XOR/ROT13/-enc", moduleDecode},
		{"4", cCyan, "Catalog", "Browse/search evasion techniques", moduleCatalog},
		{"5", cMagenta, "Sigma Rules", "Generate Sigma + ATT&CK coverage", moduleSigma},
		{"6", cMagenta, "Generate Demo", "Synthetic evasion sample for testing", moduleDemo},
		{"S", cYellow, "Settings", "Rows, scan size", moduleSettings},
		{"H", cYellow, "History", "View & search past scans", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Offline, read-only detector for AMSI-bypass, ETW-patching and general",
		"defense-evasion tradecraft in PowerShell/scripts and files you already",
		"have. It decodes -EncodedCommand layers, flags evasion markers, extracts",
		"IOCs, and maps every hit to MITRE ATT&CK. It reads data only — it never",
		"patches AMSI/ETW, bypasses anything, or executes the scripts it reads.")
	h.End()
	h.Hdr("MODULES")
	h.Rows("Scan Script    decode -enc layers + flag AMSI/ETW/evasion markers",
		"Scan Files     file or whole directory → graded findings + IOCs",
		"Decode Blob    entropy + base64 / hex / XOR / ROT13 / PS -enc recovery",
		"Catalog        knowledge base of evasion techniques (search / detail)",
		"Sigma Rules    emit a Sigma ruleset + an ATT&CK coverage summary")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OAMSIChk --help",
		"OAMSIChk --script evil.ps1 --json    (exit 3 on HIGH/CRITICAL)",
		"OAMSIChk --scan ./samples            OAMSIChk --decode BASE64STRING",
		"OAMSIChk --catalog [query]           OAMSIChk --sigma > rules.yml",
		"OAMSIChk --demo sample.ps1")
	h.End()
}

// ═══════════════════════════════════════════════════════════════
// HELP BOX
// ═══════════════════════════════════════════════════════════════

type helpBox struct{ inner int }

func (h helpBox) Line(content string) {
	if visLen(content) > h.inner {
		content = trunc(stripANSI(content), h.inner)
	}
	fmt.Println(color("║", cCyan) + padRight(content, h.inner) + color("║", cCyan))
}

func (h helpBox) Sep() { fmt.Println(color("╠"+strings.Repeat("═", h.inner)+"╣", cCyan)) }

func (h helpBox) Hdr(t string) { h.Line(color(" ◈  "+t, cBold+cWhite)); h.Line("") }

func (h helpBox) Row(t string) { h.Line(color("  "+t, cDim)) }

func (h helpBox) End() { h.Line(""); h.Sep() }

func (h helpBox) Rows(t ...string) {
	for _, s := range t {
		h.Row(s)
	}
}

func showHelp(ctx context.Context) {
	w := min(terminalWidth(), 78)
	h := helpBox{inner: w - 2}
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", h.inner)+"╗", cCyan))
	h.Line(color(fmt.Sprintf("  %s v%s  ─  %s", appName, appVersion, appTagline), cBold+cCyan))
	h.Line(color(fmt.Sprintf("  %s   │   %s", appAuthor, appWebsite), cDim))
	h.Sep()
	h.Hdr("MODULES")
	for _, m := range menuItems {
		if m.fn == nil {
			continue
		}
		d := ""
		if m.desc != "" {
			d = color("─ "+m.desc, cDim)
		}
		h.Line(fmt.Sprintf("  %s  %s %s", color("["+m.key+"]", m.clr), color(m.label, cWhite+cBold), d))
	}
	h.End()
	toolHelp(h)
	h.Hdr("SAVE RESULTS")
	h.Rows("After each operation you can save the report as TXT or JSON to:",
		"  [1] Default save directory (see Settings)",
		"  [2] Current working directory",
		"  [3] Home directory",
		"  [4] Any custom path you type",
		"You can also copy the result to the clipboard.",
		"Ctrl+C cancels a running operation and returns to the menu.")
	h.End()
	h.Hdr("FILES")
	h.Rows("History : "+historyFile, "Config  : "+configFile)
	h.Line("")
	fmt.Println(color("╚"+strings.Repeat("═", h.inner)+"╝", cCyan))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════
// MAIN MENU & ENTRY POINT
// ═══════════════════════════════════════════════════════════════

type menuItem struct {
	key, clr, label, desc string
	fn                    func(context.Context)
}

func runModule(fn func(context.Context)) {
	ctx := beginOp()
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				restoreTerminal()
				switch rec.(type) {
				case cancelSignal:
					fmt.Println()
					warnMsg("Operation cancelled.")
				case eofSignal:
					panic(rec)
				default:
					fmt.Println()
					errMsg(fmt.Sprintf("Unexpected error: %v", rec))
					fmt.Println(color(string(debug.Stack()), cDim))
				}
			}
		}()
		fn(ctx)
	}()
	endOp()
	pause()
}

func mainMenu() {
	for {
		clearScreen()
		banner()
		lw := 0
		for _, m := range menuItems {
			lw = max(lw, visLen(m.label))
		}
		for _, m := range menuItems {
			d := ""
			if m.desc != "" {
				d = color("─ "+m.desc, cDim)
			}
			fmt.Printf("  %s  %s %s\n", color("["+m.key+"]", m.clr), color(padRight(m.label, lw), cWhite), d)
		}
		fmt.Println()
		fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
		fmt.Print(color("[»] Select option: ", cYellow))
		choice := strings.ToUpper(strings.TrimSpace(readLine(context.Background())))
		if choice == "X" || choice == "Q" || choice == "EXIT" {
			fmt.Println(color("\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
			return
		}
		var fn func(context.Context)
		for _, m := range menuItems {
			if m.key == choice {
				fn = m.fn
			}
		}
		if fn == nil {
			if choice != "" {
				errMsg(fmt.Sprintf("Unknown option '%s'. Type ? for help.", choice))
				time.Sleep(time.Second)
			}
			continue
		}
		clearScreen()
		runModule(fn)
	}
}
