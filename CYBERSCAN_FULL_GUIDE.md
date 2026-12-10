# CyberScan — Complete Guide & Support Matrix

**App:** CyberScan  
**Version:** 1.0.0  
**Type:** Defensive malware / IOC scanner, quarantine, restore, purge, and reporting tool  
**Language:** Python 3, standard library only  
**Safety:** Scanned files are never executed.  
**Primary incident:** CyberneticWork multi-repository supply-chain compromise  

---

## 1. Files in this package

```text
/home/smg/CyberScan/
├── cyberscan.py                  # main application
├── README.md                     # short quick-start guide
├── CYBERSCAN_FULL_GUIDE.md       # this complete guide
├── cyberscan.sh                  # Linux/macOS launcher
└── cyberscan.bat                 # Windows launcher
```

Default state directory:

```text
~/.cyberscan/
├── quarantine/                   # quarantined files + JSON metadata
└── reports/                      # optional saved reports
```

Override the state directory:

```bash
CYBERSCAN_HOME=/tmp/cyberscan-state python3 cyberscan.py scan --path .
```

---

## 2. What CyberScan is

CyberScan is a **defensive triage scanner** for repositories, developer machines, and build hosts. It:

- Reads files and hashes them.
- Matches known incident signatures.
- Applies heuristic rules for droppers, loaders, persistence, downloaders, and destructive scripts.
- Labels each finding with an attack type, severity, evidence, and recommended action.
- Can move suspicious files to quarantine after confirmation.
- Can restore or permanently delete quarantined files through explicit commands.
- Produces JSON or Markdown reports.
- Provides an interactive menu.

It is designed for the specific **CyberneticWork** malware family:

- `init` npm dropper
- Ethereum-hosted loader (`ethplorer` / `publicnode`)
- VSCode `folderOpen` fake-font payload (`fa-solid-700.ttf`)
- Python blockchain loader
- Hidden autostart / persistence scripts
- Destructive database scripts
- Fake attendance/integrity scripts

---

## 3. What CyberScan is not

CyberScan is **not** a full antivirus or EDR. It does not:

- Execute or dynamically analyze malware.
- Scan memory, boot sectors, registry hives, or kernel drivers.
- Inspect network traffic.
- Decrypt or unpack arbitrary packers.
- Guarantee a machine is clean.
- Detect unknown/new variants that do not match a rule.
- Scan inside APK, IPA, or JAR binaries by default.
- Replace endpoint protection, EDR, SIEM, or a forensic investigation.

Use it as a fast triage and incident-response aid, not as the only security control.

---

## 4. Supported platforms

| Platform | Supported? | How to run | Notes |
|---|---:|---|---|
| **Linux** | Yes | `python3 cyberscan.py ...` or `./cyberscan.sh ...` | Scan home, repos, CI checkouts, server file trees |
| **Windows** | Yes | `python cyberscan.py ...` or `cyberscan.bat ...` | Detects Windows persistence indicators such as `schtasks`, `wscript`, `config.bat` |
| **macOS** | Yes | `python3 cyberscan.py ...` or `./cyberscan.sh ...` | Scan home, projects, LaunchAgents, build hosts |
| **WSL** | Yes | Run inside WSL like Linux | Scans Linux-side files; Windows-side paths are visible under `/mnt/c/...` |
| **Docker containers** | Yes | Run inside the container or mount source read-only | Standard Python required |
| **CI/CD runners** | Yes | Run on checkout before `npm ci` / build | Linux, Windows, macOS runners supported |
| **Android build hosts** | Yes, on the build host | Run on the Expo/React Native/Gradle machine | Does not scan the phone runtime or APK internals |
| **iOS build hosts** | Yes, on the build host | Run on macOS/Xcode/EAS build machine | Does not scan the phone runtime or IPA internals |
| **Serverless build pipelines** | Yes | Run on the build agent | Not a runtime agent |
| **Bare-metal servers** | Yes | Run on the server filesystem | File/IOC scan only |
| **Browser** | No | Not a browser app | It is a CLI tool |

### Python versions

| Python | Supported? |
|---|---:|
| 3.8 | Yes |
| 3.9 | Yes |
| 3.10 | Yes |
| 3.11 | Yes |
| 3.12 | Yes |
| 3.13 | Yes |
| 2.x | No |

No third-party packages are required.

---

## 5. Supported scan targets

CyberScan can scan:

- A single file.
- A directory tree.
- Multiple files/directories in one run.
- A repository working tree.
- A user home directory.
- A CI checkout.
- A build host directory.
- Hidden directories such as `.vscode`.
- Symlinks when `--follow-symlinks` is used.
- Dependency directories when `--include-deps` is used.
- `.git` directories when `--include-git` is used.

By default it skips:

- `.git`
- `node_modules`
- `vendor`
- `dist`
- `build`
- `.next`
- `out`
- `coverage`
- `__pycache__`
- `.cache`
- `.venv`
- `venv`
- `site-packages`
- `.tox`
- `.mypy_cache`
- `.pytest_cache`
- `.gradle`
- `Pods`

It always skips its own scanner file and its own state/quarantine directory.

---

## 6. Supported commands

| Command | Purpose |
|---|---|
| `scan` | Scan files/directories and report findings |
| `list` | List quarantined files |
| `restore <ID>` | Restore a quarantined file to its original path |
| `purge <ID> --yes` | Permanently delete one quarantined file |
| `purge --all --yes` | Permanently delete all quarantined files |
| `menu` | Interactive menu |
| `--help` | Show help |
| `--version` | Show version |

### Quick examples

```bash
# Scan current directory
python3 cyberscan.py scan --path .

# Scan home
python3 cyberscan.py scan --path "$HOME"

# Scan multiple paths
python3 cyberscan.py scan --path ./repo1 --path ./repo2

# Scan and quarantine critical/high findings with prompts
python3 cyberscan.py scan --path . --quarantine

# Quarantine all eligible findings without prompts
python3 cyberscan.py scan --path . --quarantine --yes

# Save a Markdown report
python3 cyberscan.py scan --path . --report scan-report.md

# Save a JSON report
python3 cyberscan.py scan --path . --report scan-report.json

# JSON to stdout
python3 cyberscan.py scan --path . --json

# List quarantine
python3 cyberscan.py list

# Restore
python3 cyberscan.py restore Q20261210-120000-abcdef12

# Permanently delete all quarantined files
python3 cyberscan.py purge --all --yes

# Menu
python3 cyberscan.py menu
```

---

## 7. Supported `scan` options

| Option | Meaning |
|---|---|
| `paths ...` | Positional files/directories to scan |
| `--path PATH` | File/directory to scan; repeatable |
| `--exclude PATH` | Exclude a path; repeatable |
| `--include-deps` | Include `node_modules`, `vendor`, `dist`, `build` |
| `--include-git` | Include `.git` directories |
| `--follow-symlinks` | Follow symlinks |
| `--max-size MB` | Skip files larger than this; default 25 MB |
| `--json` | Print JSON report |
| `--report FILE` | Save `.json` or `.md` report |
| `--quarantine` | Interactively quarantine eligible findings |
| `--yes` | Quarantine eligible findings without prompts |
| `--min-quarantine CRITICAL\|HIGH\|MEDIUM` | Minimum severity to quarantine; default `HIGH` |
| `--no-color` | Disable ANSI color |

### Examples

```bash
# Scan dependencies and Git objects too
python3 cyberscan.py scan --path . --include-deps --include-git

# Only quarantine critical findings
python3 cyberscan.py scan --path . --quarantine --min-quarantine CRITICAL

# Exclude a large directory
python3 cyberscan.py scan --path . --exclude ./node_modules
```

---

## 8. Supported detection types

### 8.1 Incident-specific detections

| Category | Severity | What it detects | Recommended action |
|---|---:|---|---|
| `blockchain_loader` | CRITICAL | `api.ethplorer.io`, `ethereum.publicnode.com`, `eth_getTransactionByHash`, `new Function("module")`, `createRequire(process.cwd` | Remove loader, quarantine, rotate credentials |
| `npm_init_dropper` | CRITICAL | Known `init` hashes, obfuscated `init` >15 KB, `node init` in npm scripts | Quarantine `init`, remove script hooks |
| `vscode_folder_open` | CRITICAL/HIGH/MEDIUM | `.vscode/tasks.json` with `runOn: folderOpen`; CRITICAL if `node` runs a `.ttf`/font | Quarantine `tasks.json`, do not open in VSCode |
| `vscode_fake_font` | CRITICAL | Known `fa-solid-700.ttf` hash; font extension with JavaScript content | Quarantine the fake font |
| `vscode_auto_tasks` | MEDIUM | `.vscode/settings.json` with `task.allowAutomaticTasks: true` | Set to false |
| `python_loader` | CRITICAL | Python fetches Ethereum transaction input and runs `node`/`subprocess` | Quarantine, investigate app, rotate credentials |
| `persistence_script` | HIGH | `schtasks`, `wscript`, `start-hidden.vbs`, Startup shortcuts, LaunchAgents, crontab | Remove unauthorized persistence |
| `downloader_script` | HIGH | `IEX`, `DownloadString`, `EncodedCommand`, `certutil`, `bitsadmin` | Quarantine, do not execute |
| `remote_shell` | HIGH | `curl ... | bash`, `wget ... | sh` | Quarantine, do not execute |
| `destructive_script` | HIGH | `drop-all-fks`, `prisma db push --accept-data-loss` | Remove from production runbooks |
| `integrity_script` | MEDIUM | Fake attendance/transaction POST scripts | Review business authorization |
| `exposed_credential` | HIGH | `mysql -u root -p<password>` in scripts | Remove password, rotate it, use a secret manager |
| `suspicious_script` | HIGH | `temp_auto_push.bat`, `temp_interactive_push.bat`, `config.bat` | Quarantine and inspect parent repo |
| `suspicious_artifact` | MEDIUM | `branch_structure.json` | Review file and commit history |
| `disguised_payload` | CRITICAL | JavaScript in a font/asset file | Quarantine, do not execute |
| `obfuscated_python` | HIGH | `base64.b64decode` + `exec`/`eval` | Manual review |
| `suspicious_node_exec` | HIGH | `child_process`/`exec`/`spawn` + HTTP/fetch | Manual review |
| `npm_lifecycle_script` | HIGH | `preinstall`/`postinstall`/`prepare` with curl/wget/powershell/base64/network | Review before installing |

### 8.2 Known hashes

CyberScan matches these known incident hashes:

| SHA-256 | Meaning |
|---|---|
| `02317b2af81ed3ce3effabbbe53c224fe3543ae4f9de9822b96e4444f51ab7b7` | `fa-solid-700.ttf` fake-font payload |
| `a4b4ac1fdb031425c784ec919d71f57fcc5c6034b7e2d969dff61e72aa2e1f9c` | `init` dropper variant 1 |
| `b0fd39b0fb733be885a49f401fa90f4c861caf48d711ac6e37643e7557222149` | `init` dropper variant 2 |
| `f719c7442feedbfef29eea67abf649e261b3f79521463ccf67713f4233b4a44b` | `init` dropper variant 3 |
| `1bb5ac722739b2e3180c95ce30608e04654dae3fad18bf8b83f1599c6bda9b30` | `init` dropper variant 4 |

### 8.3 Network indicators

- `api.ethplorer.io`
- `ethereum.publicnode.com`
- `*.blastapi.io`
- Ethereum address `0xa56f613D8E5339F799B38E2b2c4B2D07f811e019`
- Ethereum address `0x3b1574417524c11a7403c4b232CAcBb320CceBC6`

---

## 9. Supported severity levels

| Severity | Meaning | Default quarantine? |
|---|---|---:|
| `CRITICAL` | Known malware or equivalent behavior | Yes, with `--quarantine` |
| `HIGH` | Strong suspicious/dangerous behavior | Yes, with `--quarantine` |
| `MEDIUM` | Worth reviewing; may be legitimate | No (default min is HIGH) |
| `LOW` | Informational suspicious pattern | No |
| `INFO` | Context only | No |

Change the threshold:

```bash
--min-quarantine CRITICAL
--min-quarantine HIGH
--min-quarantine MEDIUM
```

---

## 10. Supported actions

### 10.1 Scan

Read-only. No files changed.

```bash
python3 cyberscan.py scan --path .
```

### 10.2 Quarantine

Moves eligible files to `~/.cyberscan/quarantine`.

```bash
python3 cyberscan.py scan --path . --quarantine
```

What happens:

1. Reads the file.
2. Computes SHA-256.
3. Copies it to the quarantine directory.
4. Verifies the copied hash.
5. Sets restrictive permissions.
6. Removes the original only after verification.
7. Writes a JSON metadata sidecar.
8. Adds the item to the quarantine index.

It does **not** execute the file.

### 10.3 List

```bash
python3 cyberscan.py list
```

Shows:

- Quarantine ID
- SHA-256 prefix
- Original path

### 10.4 Restore

```bash
python3 cyberscan.py restore <ID>
```

Restores the file to its original path. Refuses to overwrite an existing file.

### 10.5 Purge (permanent delete)

```bash
python3 cyberscan.py purge <ID> --yes
python3 cyberscan.py purge --all --yes
```

Permanent deletion requires explicit `--yes`.

### 10.6 Report

```bash
python3 cyberscan.py scan --path . --report scan.json
python3 cyberscan.py scan --path . --report scan.md
```

Supported report formats:

| Format | Extension | Contents |
|---|---|---|
| JSON | `.json` | Machine-readable findings, counts, verdict |
| Markdown | `.md` | Human-readable report with evidence and actions |

### 10.7 Menu

```bash
python3 cyberscan.py menu
```

Options:

1. Scan a folder
2. Scan and quarantine critical/high findings
3. List quarantine
4. Restore a quarantined file
5. Permanently delete a quarantined file
6. Exit

---

## 11. Report schema (JSON)

```json
{
  "app": "CyberScan",
  "version": "1.0.0",
  "started": "2026-12-10T23:15:37+0530",
  "duration_seconds": 1.23,
  "roots": ["/path/to/scan"],
  "files_scanned": 1234,
  "skipped": 5,
  "errors": 0,
  "counts": {
    "CRITICAL": 2,
    "HIGH": 1,
    "MEDIUM": 0,
    "LOW": 0,
    "INFO": 0
  },
  "categories": {
    "blockchain_loader": 1,
    "npm_init_dropper": 2
  },
  "verdict": "MALWARE INDICATORS FOUND — likely compromise",
  "verdict_level": "CRITICAL",
  "findings": [
    {
      "id": "F001",
      "path": "/path/file",
      "severity": "CRITICAL",
      "category": "blockchain_loader",
      "title": "Ethereum-hosted loader / RCE stager",
      "evidence": "Markers: ...",
      "action": "Quarantine or remove...",
      "line": 7,
      "sha256": "...",
      "size": 1234,
      "quarantinable": false
    }
  ]
}
```

---

## 12. Verdict meanings

| Verdict | Meaning | Recommended response |
|---|---|---|
| `MALWARE INDICATORS FOUND — likely compromise` | At least one critical signature/heuristic matched | Isolate, quarantine, rotate credentials, reimage if executed |
| `SUSPICIOUS INDICATORS FOUND — manual review required` | High-risk pattern matched | Review before acting; may be a legitimate admin script |
| `LOW-CONFIDENCE SUSPICIONS FOUND — review` | Medium-risk patterns | Check context |
| `NO KNOWN INDICATORS FOUND — this is not a guarantee` | No known indicators | Continue monitoring; scan again after updates |

---

## 13. Platform-specific usage

### 13.1 Linux

```bash
cd /home/smg/CyberScan
python3 cyberscan.py scan --path "$HOME" --report ~/cyberscan-report.md
```

Check:

- `~/.npm/_logs`
- `~/.bash_history`, `~/.zsh_history`
- `~/.config/Code/User`
- `~/.vscode/extensions`
- `~/.config/autostart`
- `crontab -l`
- `systemctl --user list-unit-files --state=enabled`
- `ps auxww | grep -E 'node .*init|fa-solid|ethplorer'`

### 13.2 Windows

```powershell
cd C:\path\to\CyberScan
python cyberscan.py scan --path C:\Users\<you> --report C:\Users\<you>\cyberscan-report.md
```

Check:

```powershell
schtasks /Query /TN "HikvisionAttendanceBridge" /V /FO LIST
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
Get-Content "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
Get-ChildItem "$env:APPDATA\Code\User"
Get-ChildItem "$env:APPDATA\npm"
```

### 13.3 macOS

```bash
cd /home/smg/CyberScan
python3 cyberscan.py scan --path "$HOME" --report ~/cyberscan-report.md
```

Check:

- `~/Library/LaunchAgents`
- `/Library/LaunchAgents`
- `/Library/LaunchDaemons`
- `~/Library/Application Support/Code/User`
- `~/.vscode/extensions`
- `~/.zsh_history`
- `~/.npm/_logs`

### 13.4 Android build host

Run on the build machine:

```bash
python3 cyberscan.py scan --path /path/to/mobile-app --include-deps
```

Check:

- `package.json` scripts for `node init`
- `functions/package.json`
- `eas.json`
- Gradle caches
- signing keys and keystore
- EAS/Expo tokens

Rebuild APK/AAB after cleanup. Rotate signing keys if the build host ran `init`.

### 13.5 iOS build host

Run on the macOS build machine:

```bash
python3 cyberscan.py scan --path /path/to/ios-app --include-deps
```

Check:

- `node init` in Expo/React Native scripts
- Xcode build scripts
- certificates and provisioning profiles
- App Store Connect keys
- EAS tokens

Rebuild IPA after cleanup. Rotate signing credentials if infected.

### 13.6 Docker / CI

```bash
python3 cyberscan.py scan --path . --report scan.json
```

Run **before** `npm ci`, `npm run build`, or `docker build`.

If the checkout is infected, do not build. Rebuild from a clean commit and block egress to the IOCs.

---

## 14. Quarantine workflow

```text
scan
  ↓
review findings
  ↓
quarantine eligible files
  ↓
list
  ↓
restore (if false positive) OR purge (if confirmed malicious)
```

### Example

```bash
# 1. Scan and save report
python3 cyberscan.py scan --path . --report scan.md

# 2. Review scan.md, then quarantine
python3 cyberscan.py scan --path . --quarantine

# 3. List
python3 cyberscan.py list

# 4. Restore a false positive
python3 cyberscan.py restore Q20261210-120000-abcdef12

# 5. Permanently delete confirmed malicious items
python3 cyberscan.py purge --all --yes
```

### What is quarantinable

Usually quarantinable:

- `init`
- `fa-solid-700.ttf`
- fake-font/JavaScript payloads
- Python loader files
- suspicious `.bat`/`.ps1`/`.vbs` droppers
- `config.bat`
- `temp_auto_push.bat`
- `temp_interactive_push.bat`

Usually **not** quarantinable automatically:

- `package.json` (edit the script)
- `.vscode/settings.json` (edit the setting)
- `.vscode/tasks.json` may be quarantined when critical
- application source files with appended loaders (edit the file)
- `deploy-verify.sh` (remove the credential)
- destructive database scripts (remove from runbooks)

---

## 15. False positives and limitations

Possible false positives:

- Legitimate `folderOpen` tasks that run `npm run lint`
- Legitimate `postinstall` scripts
- Legitimate Hikvision bridge autostart
- Legitimate admin scripts that use `schtasks`, `crontab`, or `wget`
- Legitimate database maintenance scripts
- Font files that contain unusual text data

Mitigations:

- Review the file and evidence.
- Use `--min-quarantine CRITICAL` to quarantine only the highest-confidence findings.
- Restore false positives from quarantine.

Limitations:

- Signature/heuristic only.
- No memory/registry/network scanning.
- No dynamic analysis.
- No APK/IPA internal scanning.
- Cannot prove a system is clean.
- The on-chain payload can change over time.

---

## 16. Troubleshooting

| Problem | Solution |
|---|---|
| `python: command not found` | Install Python 3.8+ or use `python3` |
| `Permission denied` | Run on readable paths; do not run as root unless necessary |
| Scan is slow | Use `--exclude`, avoid `--include-deps`, scan specific repos |
| File not quarantined | It may be non-quarantinable (e.g. `package.json`); edit it manually |
| Restore fails: original exists | Move/delete the existing file first; the app will not overwrite |
| Purge refuses | Add `--yes`; permanent deletion is intentionally explicit |
| Windows path issue | Use quoted paths, e.g. `--path "C:\Users\Name\project"` |
| Antivirus blocks quarantine | Add the quarantine directory to exclusions or use a secure volume |
| JSON report invalid | Use `--json` without other stdout; redirect stderr separately |
| `__pycache__` created | Python bytecode cache; safe to delete |

---

## 17. Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed or command succeeded |
| 1 | Usage error, restore error, or purge refusal/error |

For automation, parse JSON:

```bash
python3 cyberscan.py scan --path . --json > scan.json
python3 - <<'PY'
import json
r=json.load(open('scan.json'))
raise SystemExit(0 if r['counts']['CRITICAL']==0 else 2)
PY
```

---

## 18. Role-based guides

### 18.1 Developers

1. Do not run `npm install`, `npm start`, `npm run build`, `npm run dev`, or open the repo in VSCode until cleaned.
2. Run CyberScan on the repo.
3. Remove `init`, `node init` scripts, loader code, `.vscode` auto-run, fake font, and Python loader.
4. Rotate credentials used from the machine.
5. Reimage if the payload executed.
6. Rebuild from a clean checkout.
7. Re-scan.

### 18.2 System engineers / DevOps

1. Quarantine build agents and CI runners.
2. Run CyberScan on checkouts before building.
3. Block egress to `api.ethplorer.io`, `ethereum.publicnode.com`, `*.blastapi.io`.
4. Rotate CI secrets and deploy keys.
5. Rebuild containers from clean commits.
6. Pin GitHub Actions to commit SHAs.
7. Remove `contents: write` unless required.
8. Re-scan and monitor for 30 days.

### 18.3 Security professionals

1. Declare an incident and preserve evidence.
2. Do not execute payloads.
3. Run CyberScan for triage and reporting.
4. Hunt IOCs across endpoints, CI, containers, and logs.
5. Determine data exposure and credential scope.
6. Rotate credentials, reimage, rebuild.
7. Add YARA/Sigma/detection rules.
8. Assess breach notification obligations.

---

## 19. Incident quick reference

### Known IOCs

```text
api.ethplorer.io
ethereum.publicnode.com
*.blastapi.io
0xa56f613D8E5339F799B38E2b2c4B2D07f811e019
0x3b1574417524c11a7403c4b232CAcBb320CceBC6
fa-solid-700.ttf
auth session not found
auth error!
new Function("module"
createRequire(process.cwd
```

### Known hashes

```text
fa-solid-700.ttf:
02317b2af81ed3ce3effabbbe53c224fe3543ae4f9de9822b96e4444f51ab7b7

init variant 1:
a4b4ac1fdb031425c784ec919d71f57fcc5c6034b7e2d969dff61e72aa2e1f9c

init variant 2:
b0fd39b0fb733be885a49f401fa90f4c861caf48d711ac6e37643e7557222149

init variant 3:
f719c7442feedbfef29eea67abf649e261b3f79521463ccf67713f4233b4a44b

init variant 4:
1bb5ac722739b2e3180c95ce30608e04654dae3fad18bf8b83f1599c6bda9b30
```

### Immediate actions

1. Stop running npm scripts.
2. Do not open affected repos in VSCode.
3. Quarantine payloads.
4. Remove execution hooks.
5. Rotate credentials.
6. Reimage if executed.
7. Rebuild from clean source.
8. Re-scan.

---

## 20. Related files

- Full incident audit report:  
  `/home/smg/CyberneticWork_SECURITY_AUDIT_REPORT.md`
- App source:  
  `/home/smg/CyberScan/cyberscan.py`
- Quick-start README:  
  `/home/smg/CyberScan/README.md`

---

## 21. Installation Guide

### 21.1 Requirements

| Requirement | Minimum |
|---|---|
| Python | 3.8 or newer |
| Third-party packages | None |
| Disk | Under 100 MB for the app; quarantine size depends on files |
| Permissions | Read access to scan targets; write access to `~/.cyberscan` |
| Network | Not required |

Check Python:

```bash
python3 --version
# or on Windows
python --version
```

If Python is missing:

- **Linux:** install `python3` from the distribution package manager.
- **macOS:** install Xcode Command Line Tools or Python from python.org/Homebrew.
- **Windows:** install Python 3 from python.org or the Microsoft Store. Enable **Add Python to PATH**.

### 21.2 Install on Linux

CyberScan is portable; there is no system installer.

```bash
# Put the files somewhere permanent
mkdir -p ~/.local/share/CyberScan
cp -a /home/smg/CyberScan/. ~/.local/share/CyberScan/

cd ~/.local/share/CyberScan
chmod +x cyberscan.py cyberscan.sh
python3 cyberscan.py --version
```

Optional command shortcut:

```bash
mkdir -p ~/.local/bin
ln -sf ~/.local/share/CyberScan/cyberscan.sh ~/.local/bin/cyberscan
# Ensure ~/.local/bin is in PATH
cyberscan --version
```

Or run directly:

```bash
python3 /home/smg/CyberScan/cyberscan.py scan --path .
```

Create a private state directory:

```bash
mkdir -p ~/.cyberscan
chmod 700 ~/.cyberscan
```

### 21.3 Install on macOS

```bash
mkdir -p ~/Applications/CyberScan
cp -a /home/smg/CyberScan/. ~/Applications/CyberScan/

cd ~/Applications/CyberScan
chmod +x cyberscan.py cyberscan.sh
python3 cyberscan.py --version
```

Optional shortcut:

```bash
ln -sf ~/Applications/CyberScan/cyberscan.sh /usr/local/bin/cyberscan
cyberscan --version
```

If macOS blocks execution, run it explicitly with `python3` instead of relying on the executable bit.

### 21.4 Install on Windows

1. Install Python 3 from <https://www.python.org/downloads/windows/> or the Microsoft Store.
2. During installation, enable **Add Python to PATH**.
3. Open PowerShell or Command Prompt.
4. Verify:

```powershell
python --version
py -3 --version
```

5. Run CyberScan:

```powershell
cd C:\path\to\CyberScan
python cyberscan.py --version
python cyberscan.py scan --path C:\Users\<you>
```

Or use the launcher:

```powershell
cyberscan.bat scan --path C:\Users\<you>
```

Use quoted paths if they contain spaces:

```powershell
python cyberscan.py scan --path "C:\Users\Your Name\project"
```

Optional shortcut: create a `cyberscan.cmd` in a PATH directory that calls:

```bat
@echo off
python C:\path\to\CyberScan\cyberscan.py %*
```

### 21.5 Install on WSL

```bash
sudo apt update
sudo apt install -y python3
mkdir -p ~/CyberScan
cp -a /mnt/c/path/to/CyberScan/. ~/CyberScan/
cd ~/CyberScan
python3 cyberscan.py --version
```

Windows files are visible under `/mnt/c/...`. Scan Linux-side or Windows-side paths as needed.

### 21.6 Install in Docker

```bash
docker run --rm \
  -v /home/smg/CyberScan:/app:ro \
  -v /path/to/scan:/scan:ro \
  -v /tmp/cyberscan-state:/state \
  -e CYBERSCAN_HOME=/state \
  python:3.12-slim \
  python /app/cyberscan.py scan --path /scan --report /state/report.json
```

- `/app` is the CyberScan code, read-only.
- `/scan` is the target, read-only.
- `/state` is writable for quarantine/reports.
- Quarantine requires write access to the state directory, not the target.

### 21.7 Install in CI/CD

Copy `cyberscan.py` into a tools directory in the repository, or fetch it from a trusted internal location. Example GitHub Actions step:

```yaml
- name: CyberScan
  run: |
    python3 tools/cyberscan.py scan --path . --report cyberscan-report.json
```

Run it **before** `npm ci` / `npm run build` on an untrusted checkout. Do not execute project scripts before scanning.

A CI gate example:

```bash
python3 tools/cyberscan.py scan --path . --json > cyberscan.json
python3 - <<'PY'
import json
r = json.load(open("cyberscan.json"))
if r["counts"]["CRITICAL"]:
    raise SystemExit("Critical malware indicators found")
PY
```

### 21.8 Verify the installation

```bash
python3 cyberscan.py --version
python3 cyberscan.py --help
python3 cyberscan.py scan --path /tmp/empty-test-dir --no-color
```

Expected:

- Version prints.
- Help prints.
- Scan completes with `NO KNOWN INDICATORS FOUND` on an empty directory.

### 21.9 Uninstall

1. Restore or purge quarantined files first:
   ```bash
   python3 cyberscan.py list
   python3 cyberscan.py restore <ID>
   ```
2. Remove the app directory.
3. Remove the state directory:
   ```bash
   rm -rf ~/.cyberscan
   ```
4. Remove any symlink or PATH shortcut.

### 21.10 Installation security notes

- Keep `~/.cyberscan` mode `0700`.
- Do not run CyberScan as root unless scanning root-owned files.
- Prefer read-only mounts in Docker.
- Do not add the quarantine directory to a shared or synchronised folder.
- Do not upload quarantined malware to public services without authorization.

---

## 22. Usage Guide

### 22.1 First scan

```bash
cd /home/smg/CyberScan
python3 cyberscan.py scan --path /home/smg --report /home/smg/cyberscan-report.md
```

Review the report before taking action.

### 22.2 Basic command syntax

```bash
python3 cyberscan.py scan [paths ...] [options]
python3 cyberscan.py list
python3 cyberscan.py restore <ID>
python3 cyberscan.py purge <ID> --yes
python3 cyberscan.py purge --all --yes
python3 cyberscan.py menu
```

### 22.3 Common scenarios

#### Scan a repository

```bash
python3 cyberscan.py scan --path /path/to/repo --report repo-scan.md
```

#### Scan your home directory

```bash
python3 cyberscan.py scan --path "$HOME" --report ~/home-scan.md
```

#### Scan multiple repositories

```bash
python3 cyberscan.py scan \
  --path /home/smg/audit-repos/CyberneticWork/repo1 \
  --path /home/smg/audit-repos/CyberneticWork/repo2 \
  --report multi-scan.md
```

#### Scan dependencies and Git objects

```bash
python3 cyberscan.py scan --path . --include-deps --include-git
```

#### Incident-response scan

```bash
python3 cyberscan.py scan --path /home/smg --report ir-scan.md
python3 cyberscan.py scan --path /home/smg --quarantine --min-quarantine CRITICAL
```

#### Restore a false positive

```bash
python3 cyberscan.py list
python3 cyberscan.py restore Q20261210-120000-abcdef12
```

#### Permanently delete confirmed malware

```bash
python3 cyberscan.py purge --all --yes
```

#### JSON automation

```bash
python3 cyberscan.py scan --path . --json > scan.json
```

### 22.4 Menu walkthrough

```bash
python3 cyberscan.py menu
```

1. **Scan a folder** — report only, no changes.
2. **Scan and quarantine** — prompts per critical/high finding.
3. **List quarantine** — show IDs and original paths.
4. **Restore** — move a false positive back.
5. **Permanently delete** — requires confirmation.
6. **Exit**.

### 22.5 Usage best practices

- Scan before running `npm install`, `npm start`, `npm run build`, or `npm run dev`.
- Do not open an untrusted repo in VSCode before scanning.
- Use `--report` for evidence.
- Use `--min-quarantine CRITICAL` for initial triage.
- Review before `purge`.
- Keep quarantine private.
- Re-scan after cleanup.
- Do not rely on a single scan.

### 22.6 What to do with the output

For each finding:

1. Read the **severity**.
2. Read the **type**.
3. Check the **path** and **line**.
4. Check the **evidence**.
5. Verify the **SHA-256** if needed.
6. Follow the **action**.
7. Quarantine, edit, or ignore with justification.

---

## 23. Identification Guide — How to Identify What CyberScan Found

### 23.1 Finding fields

| Field | Meaning |
|---|---|
| `ID` | Finding identifier for this scan (`F001`, `F002`, ...) |
| `severity` | CRITICAL / HIGH / MEDIUM / LOW / INFO |
| `title` | Short description of the behavior |
| `path` | File that triggered the finding |
| `line` | Approximate line number of the first matching evidence |
| `type` | Attack category (e.g. `blockchain_loader`) |
| `evidence` | Exact markers or reason |
| `SHA256` | Hash of the file |
| `action` | Recommended next step |

### 23.2 Severity interpretation

| Severity | What it means | What to do |
|---|---|---|
| CRITICAL | Known malware or equivalent behavior | Stop, isolate, quarantine, rotate credentials, reimage if executed |
| HIGH | Strongly suspicious / dangerous | Review immediately; quarantine if unauthorized |
| MEDIUM | Review needed; may be legitimate | Check context and ownership |
| LOW | Informational pattern | Note and monitor |
| INFO | Context | No action unless related to other findings |

### 23.3 Verdict interpretation

| Verdict | Meaning |
|---|---|
| `MALWARE INDICATORS FOUND — likely compromise` | One or more critical findings. Treat as compromised until proven otherwise. |
| `SUSPICIOUS INDICATORS FOUND — manual review required` | High-risk patterns; may be legitimate admin tooling. |
| `LOW-CONFIDENCE SUSPICIONS FOUND — review` | Medium-risk patterns. |
| `NO KNOWN INDICATORS FOUND — this is not a guarantee` | No known indicators matched. Unknown variants may still exist. |

### 23.4 Decision tree

```text
Scan completes
  │
  ├─ CRITICAL found?
  │    ├─ Yes → stop execution, isolate host/repo, quarantine, rotate credentials,
  │    │         reimage if the file was executed, rebuild from clean source
  │    └─ No
  │         │
  │         ├─ HIGH found?
  │         │    ├─ Yes → review the file, owner, commit, and business context
  │         │    └─ No
  │         │         │
  │         │         ├─ MEDIUM found?
  │         │         │    ├─ Yes → review context, check whether expected
  │         │         │    └─ No → no known indicators; continue monitoring
```

### 23.5 Identify whether a repository is infected

Check for:

- `init` file larger than 15 KB.
- `package.json` scripts containing `node init`.
- `.vscode/tasks.json` with `runOn: folderOpen`.
- `.vscode/settings.json` with `task.allowAutomaticTasks: true`.
- `fa-solid-700.ttf` or `fa-solid-600.ttf` that is JavaScript.
- `src/main.ts`, `src/index.ts`, `src/server.ts`, `prisma/*.ts` with `new Function("module"`.
- `utils/session.py` with `api.ethplorer.io`.
- New `node-fetch` dependency in a frontend.
- `node init` in Git history.
- Suspicious commits by unfamiliar authors or unusually large diffs.

Safe checks:

```bash
find . -name init -size +15k -print
grep -R "node init" package.json
grep -R "folderOpen\|allowAutomaticTasks" .vscode 2>/dev/null
file fa-solid-700.ttf
sha256sum fa-solid-700.ttf
git log --all -S 'node init' --oneline
git log --all -S 'api.ethplorer.io' --oneline
```

### 23.6 Identify whether a PC is infected

#### Linux / macOS

```bash
ps auxww | grep -E 'node .*init|fa-solid|ethplorer|publicnode'
ss -tupn
lsof -i -P -n | grep node
grep -R "node init" ~/.npm/_logs ~/.bash_history ~/.zsh_history 2>/dev/null
ls -la ~/.config/autostart ~/Library/LaunchAgents 2>/dev/null
crontab -l
```

#### Windows

```powershell
Get-Process | Where-Object { $_.ProcessName -match 'node|python' }
Get-NetTCPConnection | Where-Object State -eq Established
schtasks /Query /TN "HikvisionAttendanceBridge" /V /FO LIST
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
Get-Content "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
```

#### Network

Look for DNS/TLS connections to:

- `api.ethplorer.io`
- `ethereum.publicnode.com`
- `*.blastapi.io`

### 23.7 Identify whether CI/build is infected

Check:

- Build logs for `node init`.
- Workflow steps that run `npm run build` on an untrusted checkout.
- Egress from the runner to the IOCs.
- New `node-fetch` in `package-lock.json`.
- Build artifacts containing `init`, `fa-solid-700.ttf`, or loader markers.
- GitHub audit log for new secrets, deploy keys, webhooks, or workflow changes.

### 23.8 Identify false positives

Common false positives:

| Finding | Why it can be legitimate | How to verify |
|---|---|---|
| `vscode_folder_open` | Legitimate lint task | Check command and owner; ensure it does not run a font/binary |
| `npm_lifecycle_script` | Legitimate `postinstall` | Read the script; check package provenance |
| `persistence_script` | Hikvision attendance bridge | Confirm business ownership and code review |
| `destructive_script` | Controlled dev reset script | Confirm it is not in production runbooks |
| `exposed_credential` | Legacy deployment script | Rotate anyway; remove hardcoding |
| `integrity_script` | Test data generator | Confirm authorization and environment |

### 23.9 Evidence to preserve

- CyberScan JSON/Markdown report.
- File SHA-256.
- Original path and line number.
- Git commit hash and author.
- Screenshot or terminal output.
- Relevant logs (npm, shell, CI, proxy).
- Network connection records.
- Quarantine ID.

---

## 24. Malware Identification Guide — CyberneticWork Attack Family

### 24.1 What this attack is

A multi-stage supply-chain compromise:

1. **`init` dropper** runs from npm scripts.
2. It injects a **blockchain loader** into application entry points.
3. The loader fetches payload bytes from an **Ethereum transaction** and executes them with `new Function`.
4. A second path uses a **VSCode folder-open task** to run a **fake font** containing JavaScript.
5. Python apps use a **Python loader** that fetches the same on-chain payload and runs it with `node`.

### 24.2 File indicators

| Indicator | Why it matters |
|---|---|
| `init` (~32 KB) | Dropper/injector; benign header + obfuscated payload |
| `fa-solid-700.ttf` | JavaScript payload disguised as a font |
| `fa-solid-600.ttf` | Alternate fake-font name from the incident brief |
| `.vscode/tasks.json` with `folderOpen` | Auto-runs on folder open |
| `.vscode/settings.json` with `allowAutomaticTasks` | Enables auto-run |
| `src/main.ts` / `src/index.ts` / `src/server.ts` with `new Function("module"` | Loader injection |
| `prisma/add-approver-emails-column.ts` with loader | Injected script |
| `utils/session.py` with `api.ethplorer.io` | Python loader |
| `config.bat` | Windows dropper name referenced by cleanup |
| `temp_auto_push.bat` / `temp_interactive_push.bat` | Suspicious incident artifacts |
| `branch_structure.json` | Suspicious incident artifact |

### 24.3 Network indicators

- `api.ethplorer.io`
- `ethereum.publicnode.com`
- `*.blastapi.io`
- `0xa56f613D8E5339F799B38E2b2c4B2D07f811e019`
- `0x3b1574417524c11a7403c4b232CAcBb320CceBC6`

### 24.4 Behavioral indicators

- `npm start` / `npm run build` triggers `node init`.
- A `node` process runs a `.ttf`/`.woff` file.
- VSCode opens and a hidden terminal runs `node`.
- Node makes HTTPS requests to `ethplorer`/`publicnode`.
- A temporary `.js` file is written by Python and executed with `node`.
- New `node-fetch` dependency appears in a frontend.
- A Windows scheduled task `HikvisionAttendanceBridge` or Startup shortcut appears.
- `package.json` scripts gain `node init`.
- `.vscode` files appear unexpectedly in commits.
- A commit adds a 30 KB “font” that is actually JavaScript.
- A commit adds a loader to an application entry point.

### 24.5 How to confirm malware safely

Do **not** execute the file.

```bash
# Hash
sha256sum suspicious-file
# File type
file suspicious-file
# Printable strings (no execution)
strings -n 8 suspicious-file | head
# Search for known markers
grep -aE 'ethplorer|publicnode|new Function\("module"|Auth session not found|fa-solid' suspicious-file
```

Compare the hash with the known hashes in Section 8.2.

If dynamic analysis is required, use an isolated sandbox with no network and no production credentials.

### 24.6 How to distinguish this malware from legitimate code

Strong indicators:

- Obfuscated JavaScript in a `.ttf`.
- `node` executing a font file.
- VSCode task hidden (`reveal: never`, `hide: true`).
- `new Function("module", "exports", "require", ...)` plus Ethereum API.
- `api.ethplorer.io` plus `eth_getTransactionByHash`.
- `init` file with obfuscated payload and `node init` in package scripts.
- Python `subprocess.run(["node", tempfile])` after fetching transaction input.

Weak/ambiguous indicators:

- `folderOpen` running `npm run lint` (legitimate, but review).
- `postinstall` running `prisma generate` (legitimate).
- Hikvision autostart (legitimate if owned by the business).
- Database reset scripts (legitimate in dev, dangerous in prod).

### 24.7 If malware is confirmed

1. Stop running the project.
2. Quarantine the payload.
3. Remove execution hooks (`node init`, VSCode tasks, fake font).
4. Rotate credentials from a clean machine.
5. Reimage if the payload executed.
6. Rebuild from clean source.
7. Re-scan all branches and machines.
8. Report to security/incident response.

### 24.8 What to send to the security team

- CyberScan report (`.json` and `.md`).
- File path, SHA-256, size, line number.
- Git commit hash and author.
- Hostname and OS.
- How the file was executed (if known).
- Network connections/logs.
- Quarantine ID.

### 24.9 Platform-specific malware identification

| Platform | What to check |
|---|---|
| Linux | `node init` in npm logs, `node` process with `.ttf`, egress to IOCs, `~/.config/autostart`, `crontab`, `systemd --user` |
| Windows | `schtasks /Query`, Startup folder, PowerShell history, `%APPDATA%\npm`, `%APPDATA%\Code\User`, `config.bat` |
| macOS | `node` process, LaunchAgents/Daemons, `~/Library/Application Support/Code/User`, `~/.npm/_logs` |
| Android build host | `node init` in Expo/React Native scripts, Gradle caches, signing keys, EAS tokens |
| iOS build host | `node init` in Expo/EAS/Xcode scripts, certificates, provisioning profiles, App Store Connect keys |
| Docker/CI | build logs, image layers, `node init`, `npm run build`, egress to IOCs |

### 24.10 Malware identification quick checklist

- [ ] `init` file present and >15 KB
- [ ] `package.json` contains `node init`
- [ ] `.vscode/tasks.json` contains `folderOpen`
- [ ] `.vscode/settings.json` contains `allowAutomaticTasks`
- [ ] `fa-solid-700.ttf` exists or hash matches
- [ ] Loader markers in `src/main.ts`/`src/index.ts`/`src/server.ts`
- [ ] Python loader in `utils/session.py`
- [ ] `node-fetch` added to a frontend
- [ ] Outbound traffic to `ethplorer`/`publicnode`/`blastapi`
- [ ] Windows scheduled task or Startup shortcut
- [ ] `config.bat` or temp push scripts

---

## 25. Support summary

| Support area | Included |
|---|---:|
| Linux | Yes |
| Windows | Yes |
| macOS | Yes |
| WSL | Yes |
| Docker/CI | Yes |
| Android build host | Yes |
| iOS build host | Yes |
| Python 3.8–3.13 | Yes |
| No third-party packages | Yes |
| File scan | Yes |
| Directory scan | Yes |
| Multiple paths | Yes |
| Hidden `.vscode` scan | Yes |
| Dependency scan (`--include-deps`) | Yes |
| `.git` scan (`--include-git`) | Yes |
| Symlink follow | Yes |
| Hash matching | Yes |
| Heuristic detection | Yes |
| Attack classification | Yes |
| Severity levels | Yes |
| Quarantine | Yes |
| Restore | Yes |
| Permanent delete | Yes, explicit |
| JSON report | Yes |
| Markdown report | Yes |
| Interactive menu | Yes |
| Credential/script checks | Yes, limited |
| Memory/registry/network scan | No |
| APK/IPA internal scan | No |
| Dynamic malware execution | No, by design |

---

**CyberScan is a triage tool. If it reports `MALWARE INDICATORS FOUND`, treat the machine or repository as compromised until a full forensic review proves otherwise.**
