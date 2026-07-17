# File Integrity Checker (FIM Tool)

A professional **File Integrity Monitoring (FIM)** tool written in pure Python. It builds a cryptographic hash baseline of a directory tree and later verifies the current state against that baseline to detect **modified**, **deleted**, and **newly added** files — a core defensive security control used to spot unauthorized changes, tampering, or malware persistence.

> **Disclaimer:** This is a **defensive security tool** for monitoring systems and directories you **own or are authorized to manage**. It performs no offensive actions and never modifies monitored files. See [Disclaimer](#disclaimer).

---

## Features

- 🔒 SHA256 hashing by default, with MD5 and SHA1 also selectable
- 📂 Recursive directory scanning using `pathlib`
- 🗂️ JSON baseline database (portable, human-readable, diffable)
- 🔍 Detects three change categories: **modified**, **deleted**, **added**
- 🎨 Colorized CLI output via `colorama`
- 📄 Timestamped, detailed `.txt` integrity report export
- 🛡️ Graceful handling of permission errors, broken symlinks, and corrupted baselines
- 🖥️ Dual interface: full `argparse` CLI **and** an interactive text menu
- 🧱 Clean, reusable, PEP8-compliant function design
- 🐍 Standard-library only, aside from `colorama` for terminal colors

---

## Installation

**Requirements:** Python 3.8+

```bash
git clone <your-repo-url>
cd file-integrity-checker

python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt
```

---

## Usage

### Interactive Menu Mode

Run with no arguments to get a guided menu:

```bash
python3 integrity_checker.py
```

```
=====================================================
        FILE INTEGRITY CHECKER (FIM Tool)
     Defensive Security & Monitoring Only
=====================================================

1. Create baseline
2. Verify integrity

Select an option (1-2):
```

### Command-Line Mode

**Create a baseline:**
```bash
python3 integrity_checker.py --create --dir ./my_project --baseline baseline.json
```

**Create a baseline with a specific algorithm:**
```bash
python3 integrity_checker.py --create --dir ./my_project --algorithm sha1
```

**Verify integrity against an existing baseline:**
```bash
python3 integrity_checker.py --verify --dir ./my_project --baseline baseline.json
```

**Full option reference:**
```bash
python3 integrity_checker.py --help
```

| Flag | Description | Default |
|---|---|---|
| `--create` | Create a new baseline | — |
| `--verify` | Verify against an existing baseline | — |
| `--dir` | Target directory to scan | *(required)* |
| `--baseline` | Baseline JSON file path | `baseline.json` |
| `--algorithm` | `md5`, `sha1`, or `sha256` | `sha256` |

---

## Example Output

**Creating a baseline:**
```
[*] Creating baseline for: /home/user/project
[*] Algorithm: SHA256

[+] Baseline created with 42 files.
[+] Saved to: baseline.json
```

**Verifying integrity after changes:**
```
===== INTEGRITY CHECK RESULTS =====
Unchanged files : 39
Modified files  : 1
Deleted files   : 1
Added files     : 1

MODIFIED FILES:
  [~] config/settings.py

DELETED FILES:
  [-] old_script.py

NEWLY ADDED FILES:
  [+] payload.exe

[+] Report saved to: integrity_report_20260718_101530.txt
```

> 📸 *Screenshot placeholder: CLI banner and menu*
> `docs/screenshot_menu.png`
>
> 📸 *Screenshot placeholder: colorized verification results*
> `docs/screenshot_verify.png`
>
> 📸 *Screenshot placeholder: generated TXT report*
> `docs/screenshot_report.png`

---

## Project Structure

```
file-integrity-checker/
│
├── integrity_checker.py        # Main application (all logic, single-file)
├── requirements.txt             # External dependency (colorama)
├── README.md                    # Project documentation
├── baseline.json                # Generated baseline database (after --create)
├── integrity_report_*.txt      # Auto-generated verification reports
└── docs/
    └── screenshots/              # Optional screenshots referenced above
```

---

## Disclaimer

This project is provided **strictly for defensive security and educational purposes**. By using this tool you agree that:

- You will only monitor directories and files that you **own** or have **explicit authorization** to manage.
- This tool does not modify, delete, or exfiltrate any monitored data — it only reads file contents to compute hashes.
- The author(s) and contributors accept **no liability** for misuse, data loss, or any consequences arising from use of this software.
- For production-grade FIM, consider pairing this tool with proper baseline storage security (e.g., write-once storage, checksums of the baseline itself, or a signed baseline) so an attacker cannot tamper with the baseline to hide their changes.

**Use responsibly.**
