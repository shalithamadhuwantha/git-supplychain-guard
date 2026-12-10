# CyberScan — defensive malware/IOC scanner

CyberScan is a small, standard-library Python scanner designed for the **CyberneticWork supply-chain incident**. It detects the specific loader, `init` dropper, VSCode folder-open payload, Python loader, persistence scripts, and related indicators. It also flags generic suspicious patterns (download-and-execute shell, hidden autostart, destructive database scripts).

> **Complete support matrix, all commands, all options, all detections, platform notes, and role-based guides:** [CYBERSCAN_FULL_GUIDE.md](CYBERSCAN_FULL_GUIDE.md)

It is **not** a replacement for a full EDR/AV product. It is a fast triage tool for repositories and developer machines.

## Safety rules

- **Scanned files are never executed.**
- The scanner only reads bytes and hashes files.
- `quarantine` moves a file to a private quarantine directory; it does not run or parse the file as code.
- Permanent deletion is only available through an explicit `purge` command after quarantine.
- False positives are possible. Always review the file and the finding before quarantining.
- Do not scan and quarantine production source files blindly. `package.json`, `.vscode/settings.json`, and source files are reported but are **not** automatically quarantined.

## Requirements

- Python 3.8 or newer
- No third-party packages

## Quick start

```bash
# Scan the current directory
python3 cyberscan.py scan --path .

# Scan your home directory (skips node_modules/vendor/.git by default)
python3 cyberscan.py scan --path "$HOME"

# Scan, show findings, and save a Markdown report
python3 cyberscan.py scan --path . --report ./scan-report.md

# JSON output for automation
python3 cyberscan.py scan --path . --json

# Interactive menu
python3 cyberscan.py menu
```

On Windows PowerShell:

```powershell
python .\cyberscan.py scan --path .
python .\cyberscan.py menu
```

## Commands

### `scan`

```bash
python3 cyberscan.py scan [paths ...] [options]
```

Options:

| Option | Meaning |
|---|---|
| `--path` | One or more files/directories (positional). Defaults to `.` |
| `--exclude PATH` | Exclude a path (repeatable) |
| `--include-deps` | Also scan `node_modules`, `vendor`, `dist`, `build` |
| `--include-git` | Also scan `.git` directories |
| `--follow-symlinks` | Follow symlinks |
| `--max-size MB` | Skip files larger than this (default 25 MB) |
| `--json` | Print JSON report |
| `--report FILE` | Save `.json` or `.md` report |
| `--quarantine` | Interactively quarantine eligible critical/high findings |
| `--yes` | Quarantine all eligible findings without prompts |
| `--min-quarantine CRITICAL|HIGH|MEDIUM` | Minimum severity to quarantine (default HIGH) |
| `--no-color` | Disable ANSI color |

Examples:

```bash
# Report only
python3 cyberscan.py scan --path /home/smg/audit-repos/CyberneticWork

# Quarantine critical/high findings, prompting per file
python3 cyberscan.py scan --path . --quarantine

# Quarantine all eligible findings automatically (use with care)
python3 cyberscan.py scan --path . --quarantine --yes

# Scan dependencies too
python3 cyberscan.py scan --path . --include-deps --include-git
```

### `list`

```bash
python3 cyberscan.py list
```

Shows quarantine ID, SHA-256 prefix, and original path.

### `restore`

```bash
python3 cyberscan.py restore Q20261210-120000-abcdef12
```

Moves the file back to its original path. Will not overwrite an existing file.

### `purge`

```bash
# Delete one item
python3 cyberscan.py purge Q20261210-120000-abcdef12 --yes

# Delete all quarantined items
python3 cyberscan.py purge --all --yes
```

Permanent deletion requires `--yes`.

### `menu`

```bash
python3 cyberscan.py menu
```

Simple interactive menu for scanning, quarantine, restore, and purge.

## What it detects

### Incident-specific indicators

- `fa-solid-700.ttf` SHA-256: `02317b2af81ed3ce3effabbbe53c224fe3543ae4f9de9822b96e4444f51ab7b7`
- Known `init` dropper SHA-256 hashes (4 variants)
- `api.ethplorer.io`, `getAddressTransactions`, `ethereum.publicnode.com`, `eth_getTransactionByHash`
- Ethereum addresses:
  - `0xa56f613D8E5339F799B38E2b2c4B2D07f811e019`
  - `0x3b1574417524c11a7403c4b232CAcBb320CceBC6`
- `new Function("module"` + `createRequire(process.cwd()` loader
- `Auth session not found` / `Auth Error!`
- Python `bytes.fromhex(...input...)` + `subprocess.run(["node", ...])`
- `.vscode/tasks.json` with `runOn: folderOpen` and `node` executing `.ttf`/`.woff`/font files
- `.vscode/settings.json` with `task.allowAutomaticTasks`
- `package.json` scripts containing `node init`
- `init` files larger than 15 KB with obfuscation markers
- `config.bat`, `temp_auto_push.bat`, `temp_interactive_push.bat`, `branch_structure.json`
- Hikvision autostart/persistence scripts (`schtasks`, `wscript`, `start-hidden.vbs`)
- Destructive `drop-all-fks` / `prisma db push --accept-data-loss` scripts
- Attendance simulation scripts
- Hardcoded `mysql -u root -p<password>` in scripts

### Generic suspicious patterns

- JavaScript/TypeScript with blockchain markers
- Python base64 + `exec`/`eval`
- PowerShell download/execute markers (`IEX`, `DownloadString`, `EncodedCommand`, `certutil`, `bitsadmin`)
- Shell `curl|bash` / `wget|sh`
- Font files containing JavaScript
- `package.json` install hooks with network/download commands

## Verdict meanings

| Verdict | Meaning |
|---|---|
| `MALWARE INDICATORS FOUND — likely compromise` | At least one critical signature/heuristic matched. Treat the host or repo as compromised until proven otherwise. |
| `SUSPICIOUS INDICATORS FOUND — manual review required` | High-risk patterns matched, but they may be legitimate scripts. Review before acting. |
| `LOW-CONFIDENCE SUSPICIONS FOUND — review` | Medium-risk patterns; likely benign but worth checking. |
| `NO KNOWN INDICATORS FOUND — this is not a guarantee` | No known indicators matched. The host may still be compromised by a new/unknown variant. |

## If CyberScan finds the loader / `init` / fake font

1. **Do not execute the file or run the project.**
2. Quarantine the payload:
   ```bash
   python3 cyberscan.py scan --path . --quarantine
   ```
3. Remove the execution hook:
   - `node init` from `package.json`
   - `.vscode/tasks.json` folder-open task
   - `.vscode/settings.json` `task.allowAutomaticTasks`
   - `node-fetch` if only used by the loader
4. Rotate credentials from a clean machine:
   - DB passwords
   - JWT secrets
   - Firebase service-account keys
   - OAuth private keys
   - Stripe live keys
   - Google/Groq/Tavily/Text.lk/mail passwords
   - GitHub/npm/cloud tokens
5. If the file was executed, **reimage the machine**.
6. Review Git history and all branches, not just `main`.
7. Re-scan after cleanup.

## Platform notes

### Linux / macOS

- Scan home and project directories.
- Check shell history, `~/.npm/_logs`, VSCode tasks/settings, `~/.config/autostart`, `~/Library/LaunchAgents`, `crontab -l`.
- Quarantine directory: `~/.cyberscan/quarantine`.

### Windows

- Scan `C:\Users\<user>` and project directories.
- Check:
  - `schtasks /Query /TN "HikvisionAttendanceBridge"`
  - `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`
  - `%APPDATA%\Code\User`
  - `%APPDATA%\npm`
- Quarantine directory: `%USERPROFILE%\.cyberscan\quarantine`.

### Android / iOS build hosts

- Run CyberScan on the build host, not the phone.
- Scan the repo before `expo`/`eas`/Gradle/Xcode builds.
- Rotate signing keys and build secrets if the host ran `node init`.
- Rebuild APK/AAB/IPA from clean source.
- Scan the final binary for the IOCs; CyberScan scans source files, not APK/IPA contents.

### Docker / CI

- Run CyberScan on the checkout before `npm ci`/`npm run build`.
- Do not run `npm start`/`npm run build` on an infected checkout.
- Block egress to the IOCs.
- Rebuild images from clean commits.

## Configuration

State directory defaults to `~/.cyberscan`. Override with:

```bash
CYBERSCAN_HOME=/tmp/cyberscan-state python3 cyberscan.py scan --path .
```

Quarantine: `$CYBERSCAN_HOME/quarantine`  
Reports: `$CYBERSCAN_HOME/reports`

## Limitations

- Signature/heuristic scanner, not a full antivirus.
- Does not scan memory, boot sectors, registry, or network traffic.
- Does not execute or dynamically analyze payloads.
- Cannot detect unknown/new variants that do not match a pattern.
- Some legitimate developer scripts can match generic patterns; review findings.
- The on-chain payload can change; hashes and network IOCs may evolve.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed (findings may still exist) |
| 1 | Usage or command error |

Use `--json` and parse the `verdict_level` field for automation.

## Recommended companion actions

- Rotate all credentials listed in the full audit report.
- Add `gitleaks`/`trufflehog` to CI.
- Pin GitHub Actions to commit SHAs.
- Use `npm ci --ignore-scripts` for inspection only.
- Disable VSCode workspace trust for untrusted repositories.
- Reimage developer endpoints that executed the payload.
