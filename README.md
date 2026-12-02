<h1 align="center">🦉 OAMSIChk</h1>

<p align="center"><b>AMSI / ETW / Defense-Evasion Detector</b><br/>
offline · decodes -EncodedCommand · obfuscation scoring · Sigma · ATT&CK</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ODefend-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAMSIChk/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only scripts and files you are authorised to inspect. Detection only — never patches AMSI/ETW. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAMSIChk is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAMSIChk is a defensive, offline AMSI/ETW/defense-evasion detector written in Go. It scans scripts and directories, decodes PowerShell -EncodedCommand blobs, scores obfuscation, lists an evasion technique catalog, and can emit Sigma rules — without ever patching AMSI/ETW or executing a script. Reports export as txt/json/md/csv/SARIF.

---

## 💭 Why I built this

Blue-team reviews kept drowning in encoded PowerShell and copy-paste AMSI bypass snippets. I wanted a detector that only reads and reports — never patches, never runs the sample — with Sigma and ATT&CK already attached. That is OAMSIChk.

— Khaled.s.Haddad

---

## ✨ Features

- **Script / directory scan** for AMSI/ETW evasion markers
- **-EncodedCommand decode** and multi-layer blob analysis
- **Evasion catalog** with search and ATT&CK mapping
- **Sigma ruleset** emission for your SIEM
- **Demo sample** generator for testing detections
- txt / json / md / csv / SARIF export
- Detection only — never patches AMSI/ETW or runs scripts

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAMSIChk` from the
[v1.0 release](https://github.com/owlsecx/OAMSIChk/releases/tag/v1.0):

```bash
chmod +x OAMSIChk
./OAMSIChk
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAMSIChk.git
cd OAMSIChk
go build -o OAMSIChk .
./OAMSIChk
```

---

## 🚀 Usage

```bash
# scan a script (decodes -EncodedCommand)
OAMSIChk --script sample.ps1

# scan a directory for markers
OAMSIChk --scan ./payloads --save report.sarif

# decode a blob
OAMSIChk --decode 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...'

# list / search the technique catalog
OAMSIChk --catalog amsi

# emit Sigma rules
OAMSIChk --sigma > amsi-etw.yml
```

Run `OAMSIChk` with no flags for the interactive menu where available. `--help` lists every flag.

---

## 🗂️ Project layout

```
audit.go
catalogview.go
config.go
decode.go
ioc.go
main.go
mitre.go
prompt.go
report.go
scan.go
tui.go
ui.go
util.go
```

---

## 🔍 Transparency

OAMSIChk is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OAMSIChk/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OAMSIChk is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
