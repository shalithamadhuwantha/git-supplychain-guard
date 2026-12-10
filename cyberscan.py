#!/usr/bin/env python3
"""
CyberScan — defensive malware / IOC scanner for the CyberneticWork incident.

Safety design:
- Read-only scanning. Scanned files are never executed.
- Detection is signature + heuristic based.
- "quarantine" moves a file to a private quarantine directory; it does not
  execute or parse the file as code.
- Irreversible deletion is only available through the explicit "purge"
  command, after quarantine.

Requires only the Python standard library (Python 3.8+).

Usage:
    python3 cyberscan.py scan --path .
    python3 cyberscan.py scan --path /home/user --quarantine
    python3 cyberscan.py list
    python3 cyberscan.py restore Q20261210-120000-abcdef12
    python3 cyberscan.py purge --all
    python3 cyberscan.py menu

Set CYBERSCAN_HOME to relocate state:
    CYBERSCAN_HOME=/tmp/cyberscan-home python3 cyberscan.py scan --path .
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import textwrap
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple


APP_NAME = "CyberScan"
APP_VERSION = "1.0.0"
BASE_DIR = Path(os.environ.get("CYBERSCAN_HOME", str(Path.home() / ".cyberscan"))).expanduser()
QUARANTINE_DIR = BASE_DIR / "quarantine"
REPORT_DIR = BASE_DIR / "reports"
INDEX_FILE = QUARANTINE_DIR / "index.json"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_COLOR = {
    "CRITICAL": "\033[1;31m",
    "HIGH": "\033[1;33m",
    "MEDIUM": "\033[1;35m",
    "LOW": "\033[1;36m",
    "INFO": "\033[0;37m",
}
RESET = "\033[0m"
BOLD = "\033[1m"

DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_MIN_QUARANTINE = "HIGH"

SKIP_DIR_NAMES = {
    "node_modules", "vendor", "dist", "build", ".next", "out", "coverage",
    "__pycache__", ".cache", ".venv", "venv", "site-packages", ".tox",
    ".mypy_cache", ".pytest_cache", ".gradle", "Pods",
}

EXCLUDED_SELF_NAMES = {".git", "Cyberscan"}  # defensive only

# ---------------------------------------------------------------------------
# Known-bad signatures from the CyberneticWork incident.
# ---------------------------------------------------------------------------

KNOWN_HASHES = {
    # fake-font JavaScript payload
    "02317b2af81ed3ce3effabbbe53c224fe3543ae4f9de9822b96e4444f51ab7b7": (
        "CRITICAL",
        "vscode_fake_font",
        "Known fake-font JavaScript payload",
        "SHA-256 matches the known fa-solid-700.ttf payload from this incident.",
        "Quarantine immediately. Do not open the repository in VSCode.",
    ),
    # init dropper variants
    "a4b4ac1fdb031425c784ec919d71f57fcc5c6034b7e2d969dff61e72aa2e1f9c": (
        "CRITICAL",
        "npm_init_dropper",
        "Known init dropper (variant 1)",
        "SHA-256 matches a known malicious init dropper.",
        "Quarantine immediately. Remove node init from package.json.",
    ),
    "b0fd39b0fb733be885a49f401fa90f4c861caf48d711ac6e37643e7557222149": (
        "CRITICAL",
        "npm_init_dropper",
        "Known init dropper (variant 2)",
        "SHA-256 matches a known malicious init dropper.",
        "Quarantine immediately. Remove node init from package.json.",
    ),
    "f719c7442feedbfef29eea67abf649e261b3f79521463ccf67713f4233b4a44b": (
        "CRITICAL",
        "npm_init_dropper",
        "Known init dropper (variant 3)",
        "SHA-256 matches a known malicious init dropper.",
        "Quarantine immediately. Remove node init from package.json.",
    ),
    "1bb5ac722739b2e3180c95ce30608e04654dae3fad18bf8b83f1599c6bda9b30": (
        "CRITICAL",
        "npm_init_dropper",
        "Known init dropper (variant 4)",
        "SHA-256 matches a known malicious init dropper.",
        "Quarantine immediately. Remove node init from package.json.",
    ),
}

NAME_RULES = {
    "fa-solid-600.ttf": (
        "HIGH", "vscode_fake_font",
        "Fake-font filename used by folder-open loader",
        "Filename matches a known disguised-JavaScript payload name.",
        "Check whether the file is JavaScript; quarantine if so.",
    ),
    "fa-solid-700.ttf": (
        "HIGH", "vscode_fake_font",
        "Fake-font filename used by folder-open loader",
        "Filename matches a known disguised-JavaScript payload name.",
        "Check whether the file is JavaScript; quarantine if so.",
    ),
    "temp_auto_push.bat": (
        "HIGH", "suspicious_script",
        "Suspicious temp auto-push script",
        "Filename matches an indicator from the incident brief.",
        "Quarantine and inspect the parent repository.",
    ),
    "temp_interactive_push.bat": (
        "HIGH", "suspicious_script",
        "Suspicious temp interactive-push script",
        "Filename matches an indicator from the incident brief.",
        "Quarantine and inspect the parent repository.",
    ),
    "branch_structure.json": (
        "MEDIUM", "suspicious_artifact",
        "Suspicious branch-structure artifact",
        "Filename matches an incident indicator.",
        "Review the file and its commit history.",
    ),
    "config.bat": (
        "HIGH", "suspicious_script",
        "Suspicious config.bat dropper name",
        "Filename is associated with the Windows dropper in the cleanup diff.",
        "Quarantine and inspect the parent repository.",
    ),
}

BLOCKCHAIN_MARKERS = [
    "api.ethplorer.io",
    "getaddresstransactions",
    "ethereum.publicnode.com",
    "eth_gettransactionbyhash",
    "auth session not found",
    "auth error!",
    'new function("module"',
    "createrequire(process.cwd",
    "0xa56f613d8e5339f799b38e2b2c4b2d07f811e019",
    "0x3b1574417524c11a7403c4b232cacbb320ccebc6",
]

INIT_MARKERS = [
    "nwgf_ar",
    "createrequire",
    "atob(",
    "parseint(0x",
    "uint8array",
    "textdecoder",
    "new function",
    "string.fromcharcode",
]

JS_SUSPICIOUS_MARKERS = [
    "child_process",
    "exec(",
    "spawn(",
    "powershell",
    "certutil",
    "bitsadmin",
    "mshta",
    "downloadstring",
    "invoke-expression",
]

PERSISTENCE_MARKERS = [
    "schtasks",
    "wscript",
    "start-hidden.vbs",
    "install-autostart",
    "startup",
    "launchagent",
    "launchdaemon",
    "crontab",
    "systemctl --user",
]

DOWNLOAD_MARKERS = [
    "downloadstring",
    "invoke-expression",
    "iex(",
    "certutil -urlcache",
    "bitsadmin",
    "-encodedcommand",
    "frombase64string",
]

DESTRUCTIVE_MARKERS = [
    "drop-all-fks",
    "accept-data-loss",
    "prisma db push --accept-data-loss",
]

INTEGRITY_MARKERS = [
    "attendance_simulate",
    "time-cards",
    "curl --request post",
]

FONT_EXTS = {".ttf", ".woff", ".woff2", ".eot", ".otf"}
SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".sh", ".bash"}
JS_EXTS = {".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"}
PY_EXTS = {".py"}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    id: str
    path: str
    severity: str
    category: str
    title: str
    evidence: str
    action: str
    line: Optional[int] = None
    sha256: str = ""
    size: int = 0
    quarantinable: bool = False

    def sort_key(self) -> Tuple[int, str, str]:
        return (-SEVERITY_ORDER.get(self.severity, 0), self.path, self.title)


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def color(text: str, severity: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{SEVERITY_COLOR.get(severity, '')}{text}{RESET}"


def line_of(text: str, needle: str) -> Optional[int]:
    if not needle:
        return None
    idx = text.lower().find(needle.lower())
    if idx < 0:
        return None
    return text.count("\n", 0, idx) + 1


def sha256_file(path: Path, limit: Optional[int] = None) -> str:
    h = hashlib.sha256()
    remaining = limit
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            if remaining is not None:
                chunk = chunk[:remaining]
                remaining -= len(chunk)
            h.update(chunk)
            if remaining is not None and remaining <= 0:
                break
    return h.hexdigest()


def looks_like_javascript(text: str) -> bool:
    sample = text[:50000].lower()
    score = 0
    for marker in ("function ", "const ", "let ", "var ", "=>", "require(", "module.exports", "new function", "atob(", "eval("):
        if marker in sample:
            score += 1
    return score >= 2


def safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._-")
    return (cleaned or "file")[:100]


# ---------------------------------------------------------------------------
# Scanning rules
# ---------------------------------------------------------------------------

def scan_file(path: Path, max_bytes: int) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()

    def add(
        severity: str,
        category: str,
        title: str,
        evidence: str,
        action: str,
        line: Optional[int] = None,
        quarantinable: bool = False,
    ) -> None:
        key = (category, title, line)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                id="",
                path=str(path),
                severity=severity,
                category=category,
                title=title,
                evidence=evidence,
                action=action,
                line=line,
                quarantinable=quarantinable,
            )
        )

    try:
        stat = path.stat()
    except OSError:
        return findings

    if not path.is_file():
        return findings
    if stat.st_size > max_bytes:
        return findings

    raw = path.read_bytes()
    text = raw.decode("utf-8", "ignore")
    lower = text.lower()
    name = path.name.lower()
    suffix = path.suffix.lower()
    digest = hashlib.sha256(raw).hexdigest()
    size = len(raw)

    # 1. Known hash signatures
    if digest in KNOWN_HASHES:
        sev, cat, title, evidence, action = KNOWN_HASHES[digest]
        add(sev, cat, title, evidence, action, quarantinable=True)

    # 2. Known filename signatures
    if name in NAME_RULES:
        sev, cat, title, evidence, action = NAME_RULES[name]
        # A font-named file is only critical if it actually contains JS.
        if name.startswith("fa-solid-") and suffix in FONT_EXTS:
            if looks_like_javascript(text):
                add("CRITICAL", cat, "Disguised JavaScript in a font file", "File has a .ttf/.woff extension but contains JavaScript.", "Quarantine immediately. Do not run node against this file.", quarantinable=True)
            else:
                add(sev, cat, title, evidence, action, quarantinable=True)
        else:
            add(sev, cat, title, evidence, action, quarantinable=True)

    # 3. init dropper
    if name == "init" and size > 15000:
        hits = [m for m in INIT_MARKERS if m in lower]
        if len(hits) >= 2:
            add(
                "CRITICAL",
                "npm_init_dropper",
                "Obfuscated init dropper",
                "Suspicious init payload; markers: " + ", ".join(hits[:6]),
                "Quarantine this file. Remove node init from package.json. Do not run npm.",
                line=line_of(text, hits[0]) if hits else None,
                quarantinable=True,
            )

    # 4. Blockchain loader in JS/TS
    if suffix in JS_EXTS:
        hits = [m for m in BLOCKCHAIN_MARKERS if m in lower]
        if hits:
            add(
                "CRITICAL",
                "blockchain_loader",
                "Ethereum-hosted loader / RCE stager",
                "Markers: " + ", ".join(hits[:8]),
                "Quarantine or remove the appended loader. Do not run the app. Rotate credentials.",
                line=line_of(text, hits[0]),
                quarantinable=False,
            )
        if any(m in lower for m in JS_SUSPICIOUS_MARKERS) and any(m in lower for m in ("exec(", "spawn(", "child_process")):
            if any(m in lower for m in ("http", "https", "fetch(", "axios")):
                add(
                    "HIGH",
                    "suspicious_node_exec",
                    "Node process execution with network access",
                    "child_process / exec / spawn combined with HTTP/fetch behavior.",
                    "Manual review. Do not execute. Check for exfiltration.",
                    line=line_of(text, "child_process"),
                    quarantinable=False,
                )

    # 5. Python loader
    if suffix in PY_EXTS:
        if ("api.ethplorer.io" in lower or "eth_gettransactionbyhash" in lower) and (
            "subprocess" in lower or "node" in lower or "exec(" in lower
        ):
            add(
                "CRITICAL",
                "python_loader",
                "Python blockchain downloader/executor",
                "Fetches Ethereum transaction input and runs it with node/subprocess.",
                "Quarantine this file. Investigate the parent app and rotate credentials.",
                line=line_of(text, "api.ethplorer.io") or line_of(text, "subprocess"),
                quarantinable=True,
            )
        if "base64.b64decode" in lower and ("exec(" in lower or "eval(" in lower):
            add(
                "HIGH",
                "obfuscated_python",
                "Obfuscated Python execution",
                "base64 decoding combined with exec/eval.",
                "Manual review. Do not execute.",
                line=line_of(text, "b64decode"),
                quarantinable=False,
            )

    # 6. VSCode tasks.json
    if path.name.lower() == "tasks.json" and path.parent.name == ".vscode":
        clean = text.lstrip("\ufeff")
        parsed = None
        try:
            parsed = json.loads(clean)
        except Exception:
            parsed = None

        if isinstance(parsed, dict):
            for task in parsed.get("tasks", []) or []:
                if not isinstance(task, dict):
                    continue
                run_on = str(task.get("runOptions", {}).get("runOn", "")).lower()
                command = str(task.get("command", "")).lower()
                args = task.get("args", [])
                argtext = " ".join(str(a) for a in args).lower()
                presentation = task.get("presentation", {}) or {}
                hidden = bool(task.get("hide")) or presentation.get("reveal") == "never" or presentation.get("echo") is False
                suspicious_target = command in ("node", "node.exe", "npx") and any(ext in argtext for ext in (".ttf", ".woff", ".woff2", ".eot", ".otf"))
                if run_on == "folderopen":
                    if suspicious_target:
                        add(
                            "CRITICAL",
                            "vscode_folder_open",
                            "VSCode folder-open auto-run of a disguised file",
                            f"Task '{task.get('label','')}' runs {command} {argtext}".strip(),
                            "Quarantine tasks.json. Do not open this repository in VSCode.",
                            line=line_of(text, "folderOpen"),
                            quarantinable=True,
                        )
                    else:
                        add(
                            "HIGH" if hidden else "MEDIUM",
                            "vscode_folder_open",
                            "VSCode folder-open auto-run task",
                            f"Task '{task.get('label','')}' runs on folderOpen; hidden={hidden}.",
                            "Disable automatic tasks and review the task command.",
                            line=line_of(text, "folderOpen"),
                            quarantinable=True,
                        )
        else:
            if re.search(r'"runOn"\s*:\s*"folderOpen"', clean, re.I):
                sev = "CRITICAL" if ('"node"' in clean.lower() and ".ttf" in clean.lower()) else "HIGH"
                add(
                    sev,
                    "vscode_folder_open",
                    "VSCode folder-open auto-run task (unparsed JSON)",
                    "tasks.json contains runOn=folderOpen and could not be parsed as strict JSON.",
                    "Review manually. Do not open the repository in VSCode.",
                    line=line_of(text, "folderOpen"),
                    quarantinable=True,
                )

    # 7. VSCode settings
    if path.name.lower() == "settings.json" and path.parent.name == ".vscode":
        if re.search(r'"task\.allowAutomaticTasks"\s*:\s*true', text, re.I):
            add(
                "MEDIUM",
                "vscode_auto_tasks",
                "VSCode automatic tasks enabled",
                "task.allowAutomaticTasks=true allows folder-open tasks to run automatically.",
                "Set to false. Review .vscode/tasks.json.",
                line=line_of(text, "allowAutomaticTasks"),
                quarantinable=False,
            )

    # 8. package.json lifecycle scripts
    if name == "package.json":
        parsed = None
        try:
            parsed = json.loads(text.lstrip("\ufeff"))
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            scripts = parsed.get("scripts", {}) or {}
            for script_name, value in scripts.items():
                if not isinstance(value, str):
                    continue
                if re.search(r"\bnode\s+init\b", value, re.I):
                    add(
                        "CRITICAL",
                        "npm_lifecycle_dropper",
                        f"npm script '{script_name}' runs node init",
                        value,
                        "Remove node init from this script. Quarantine init. Do not run npm.",
                        line=line_of(text, "node init"),
                        quarantinable=False,
                    )
                if script_name in ("preinstall", "postinstall", "prepare") and any(
                    marker in value.lower()
                    for marker in ("curl", "wget", "powershell", "iex", "base64", "node -e", "http://", "https://")
                ):
                    add(
                        "HIGH",
                        "npm_lifecycle_script",
                        f"Suspicious {script_name} lifecycle script",
                        value,
                        "Review before installing dependencies. Use npm ci --ignore-scripts.",
                        line=line_of(text, script_name),
                        quarantinable=False,
                    )
        else:
            if re.search(r"\bnode\s+init\b", text, re.I):
                add(
                    "HIGH",
                    "npm_lifecycle_dropper",
                    "package.json contains node init",
                    "Could not parse JSON; text contains node init.",
                    "Review manually. Do not run npm.",
                    line=line_of(text, "node init"),
                    quarantinable=False,
                )

    # 9. Scripts / persistence / downloaders
    if suffix in SCRIPT_EXTS:
        persistence_hits = [m for m in PERSISTENCE_MARKERS if m in lower]
        download_hits = [m for m in DOWNLOAD_MARKERS if m in lower]
        if persistence_hits and any(m in lower for m in ("node", "wscript", "start-hidden", "schtasks", "startup")):
            add(
                "HIGH",
                "persistence_script",
                "Hidden autostart / persistence script",
                "Markers: " + ", ".join(persistence_hits[:6]),
                "Review the script. Remove scheduled task/startup shortcut if unauthorized.",
                line=line_of(text, persistence_hits[0]),
                quarantinable=True,
            )
        if download_hits:
            add(
                "HIGH",
                "downloader_script",
                "Script downloads or decodes a remote payload",
                "Markers: " + ", ".join(download_hits[:6]),
                "Quarantine. Do not execute. Inspect the parent repository.",
                line=line_of(text, download_hits[0]),
                quarantinable=True,
            )
        if any(m in lower for m in DESTRUCTIVE_MARKERS):
            add(
                "HIGH",
                "destructive_script",
                "Destructive database script",
                "Drops foreign keys or runs prisma db push --accept-data-loss.",
                "Remove from production runbooks. Do not run against production.",
                line=line_of(text, "accept-data-loss") or line_of(text, "drop-all-fks"),
                quarantinable=False,
            )
        if any(m in lower for m in INTEGRITY_MARKERS) and "curl" in lower:
            add(
                "MEDIUM",
                "integrity_script",
                "Attendance/transaction integrity simulation script",
                "Posts fabricated records to an application API.",
                "Review business authorization. Do not run against production.",
                line=line_of(text, "curl --request POST") or line_of(text, "time-cards"),
                quarantinable=False,
            )

    # 10. Shell remote execution
    if suffix in (".sh", ".bash"):
        if re.search(r"(curl|wget)[^\n|]*\|\s*(bash|sh)", lower):
            add(
                "HIGH",
                "remote_shell",
                "Download-and-execute shell pipeline",
                "curl/wget piped into bash/sh.",
                "Quarantine. Do not execute.",
                line=line_of(text, "| bash") or line_of(text, "| sh"),
                quarantinable=True,
            )
        if re.search(r"mysql\s+-u\s+root\s+-p[0-9A-Za-z!@#$%^&*._-]{6,}", lower):
            add(
                "HIGH",
                "exposed_credential",
                "Hardcoded MySQL root password in script",
                "Script contains mysql -u root -p<password>.",
                "Remove the password, rotate it, and use a secret manager.",
                line=line_of(text, "mysql -u root -p"),
                quarantinable=False,
            )

    # 11. Generic disguised script in a font/asset file
    if suffix in FONT_EXTS and looks_like_javascript(text):
        # Avoid duplicating the more specific fa-solid-* finding above.
        if not any(f.category == "vscode_fake_font" for f in findings):
            add(
                "CRITICAL",
                "disguised_payload",
                "JavaScript disguised as a font/asset file",
                "Font extension but JavaScript-like content.",
                "Quarantine. Do not execute.",
                line=1,
                quarantinable=True,
            )

    for finding in findings:
        finding.sha256 = digest
        finding.size = size
    return findings


# ---------------------------------------------------------------------------
# File walking
# ---------------------------------------------------------------------------

def should_skip_dir(path: Path, include_deps: bool, include_git: bool) -> bool:
    name = path.name
    if path == BASE_DIR or BASE_DIR in path.parents:
        return True
    if name == ".git" and not include_git:
        return True
    if name in (".git",):
        return False
    if name in SKIP_DIR_NAMES and not include_deps:
        return True
    return False


def iter_files(
    roots: Sequence[Path],
    include_deps: bool,
    include_git: bool,
    follow_symlinks: bool,
) -> Iterable[Path]:
    self_path = Path(__file__).resolve()
    for root in roots:
        root = root.expanduser()
        if not root.exists():
            continue
        if root.is_file():
            if root.resolve() != self_path:
                yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
            current = Path(dirpath)
            dirnames[:] = [
                d for d in dirnames
                if not should_skip_dir(current / d, include_deps, include_git)
            ]
            for filename in filenames:
                path = current / filename
                try:
                    if path.is_symlink() and not follow_symlinks:
                        continue
                    if path.resolve() == self_path:
                        continue
                except OSError:
                    continue
                yield path


# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------

class Quarantine:
    def __init__(self) -> None:
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        self.items: List[dict] = []
        self._load()

    def _load(self) -> None:
        if INDEX_FILE.exists():
            try:
                data = json.loads(INDEX_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("items"), list):
                    self.items = data["items"]
            except Exception:
                self.items = []

    def _save(self) -> None:
        tmp = INDEX_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps({"items": self.items}, indent=2), encoding="utf-8")
        os.replace(tmp, INDEX_FILE)

    def add(self, path: Path, finding: Finding) -> dict:
        path = path.expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(str(path))

        digest = sha256_file(path)
        qid = f"Q{time.strftime('%Y%m%d-%H%M%S')}-{digest[:8]}"
        dest = QUARANTINE_DIR / f"{qid}-{safe_name(path.name)}.quarantine"
        sidecar = dest.with_name(dest.name + ".json")

        shutil.copy2(path, dest)
        if sha256_file(dest) != digest:
            try:
                dest.unlink()
            except OSError:
                pass
            raise RuntimeError("Quarantine copy verification failed")

        try:
            os.chmod(dest, 0o400)
        except OSError:
            pass

        try:
            path.unlink()
        except OSError as exc:
            try:
                dest.unlink()
            except OSError:
                pass
            raise RuntimeError(f"Could not remove original file: {exc}") from exc

        record = {
            "id": qid,
            "original_path": str(path),
            "quarantine_path": str(dest),
            "sha256": digest,
            "size": path.stat().st_size if path.exists() else finding.size,
            "finding": asdict(finding),
            "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        sidecar.write_text(json.dumps(record, indent=2), encoding="utf-8")
        self.items.append(record)
        self._save()
        return record

    def find(self, qid: str) -> Optional[dict]:
        for item in self.items:
            if item.get("id") == qid:
                return item
        return None

    def restore(self, qid: str, force: bool = False) -> Path:
        item = self.find(qid)
        if not item:
            raise KeyError(qid)
        dest = Path(item["quarantine_path"])
        original = Path(item["original_path"])
        if original.exists() and not force:
            raise FileExistsError(f"Original path exists: {original}")
        original.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(dest), str(original))
        sidecar = dest.with_name(dest.name + ".json")
        try:
            sidecar.unlink()
        except OSError:
            pass
        self.items = [x for x in self.items if x.get("id") != qid]
        self._save()
        return original

    def purge(self, qid: str) -> None:
        item = self.find(qid)
        if not item:
            raise KeyError(qid)
        dest = Path(item["quarantine_path"])
        sidecar = dest.with_name(dest.name + ".json")
        for p in (dest, sidecar):
            try:
                p.unlink()
            except OSError:
                pass
        self.items = [x for x in self.items if x.get("id") != qid]
        self._save()

    def purge_all(self) -> int:
        count = 0
        for item in list(self.items):
            self.purge(item["id"])
            count += 1
        return count

    def print_list(self) -> None:
        if not self.items:
            print("Quarantine is empty.")
            return
        print(f"{'ID':38} {'SHA256':12} {'ORIGINAL'}")
        print("-" * 100)
        for item in self.items:
            print(f"{item.get('id',''):38} {str(item.get('sha256',''))[:12]:12} {item.get('original_path','')}")
        print(f"\n{len(self.items)} item(s). Quarantine dir: {QUARANTINE_DIR}")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def dedupe_findings(findings: List[Finding]) -> List[Finding]:
    """Keep one finding per file/category, preferring higher severity and richer evidence."""
    best = {}
    for finding in findings:
        key = (finding.path, finding.category)
        current = best.get(key)
        if current is None:
            best[key] = finding
            continue
        new_rank = (SEVERITY_ORDER.get(finding.severity, 0), len(finding.evidence))
        old_rank = (SEVERITY_ORDER.get(current.severity, 0), len(current.evidence))
        if new_rank > old_rank:
            best[key] = finding
    return list(best.values())


def build_report(
    roots: Sequence[Path],
    files_scanned: int,
    skipped: int,
    errors: int,
    findings: List[Finding],
    started: float,
) -> dict:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    categories = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        categories[finding.category] = categories.get(finding.category, 0) + 1

    if counts.get("CRITICAL", 0):
        verdict = "MALWARE INDICATORS FOUND — likely compromise"
        verdict_level = "CRITICAL"
    elif counts.get("HIGH", 0):
        verdict = "SUSPICIOUS INDICATORS FOUND — manual review required"
        verdict_level = "HIGH"
    elif counts.get("MEDIUM", 0):
        verdict = "LOW-CONFIDENCE SUSPICIONS FOUND — review"
        verdict_level = "MEDIUM"
    else:
        verdict = "NO KNOWN INDICATORS FOUND — this is not a guarantee"
        verdict_level = "INFO"

    return {
        "app": APP_NAME,
        "version": APP_VERSION,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "duration_seconds": round(time.time() - started, 2),
        "roots": [str(r) for r in roots],
        "files_scanned": files_scanned,
        "skipped": skipped,
        "errors": errors,
        "counts": counts,
        "categories": categories,
        "verdict": verdict,
        "verdict_level": verdict_level,
        "findings": [asdict(f) for f in findings],
    }


def write_json_report(report: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def write_markdown_report(report: dict, path: Path) -> None:
    lines = []
    lines.append(f"# {APP_NAME} scan report\n")
    lines.append(f"- **Verdict:** {report['verdict']}")
    lines.append(f"- **Started:** {report['started']}")
    lines.append(f"- **Duration:** {report['duration_seconds']}s")
    lines.append(f"- **Files scanned:** {report['files_scanned']}")
    lines.append(f"- **Skipped:** {report['skipped']}")
    lines.append(f"- **Errors:** {report['errors']}")
    lines.append("")
    lines.append("## Counts\n")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"- **{sev}:** {report['counts'].get(sev, 0)}")
    lines.append("")
    lines.append("## Findings\n")
    for f in report["findings"]:
        lines.append(f"### {f['id']} — {f['severity']} — {f['title']}\n")
        lines.append(f"- **File:** `{f['path']}`")
        if f.get("line"):
            lines.append(f"- **Line:** {f['line']}")
        lines.append(f"- **Category:** `{f['category']}`")
        lines.append(f"- **Evidence:** {f['evidence']}")
        lines.append(f"- **SHA-256:** `{f.get('sha256','')}`")
        lines.append(f"- **Action:** {f['action']}")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------------
# Scan command
# ---------------------------------------------------------------------------

def run_scan(
    root_paths: Sequence[str],
    excludes: Sequence[str],
    include_deps: bool,
    include_git: bool,
    max_bytes: int,
    use_color: bool,
    as_json: bool,
    report_path: Optional[str],
    quarantine_enabled: bool,
    assume_yes: bool,
    min_quarantine: str,
    follow_symlinks: bool,
) -> Tuple[List[Finding], dict]:
    started = time.time()
    roots = [Path(p).expanduser() for p in root_paths] or [Path(".")]
    exclude_resolved = [str(Path(p).expanduser().resolve()) for p in excludes]

    if not as_json:
        print(f"{BOLD}{APP_NAME} {APP_VERSION}{RESET}")
        print(f"Scanning: {', '.join(str(r) for r in roots)}")
        print(f"Quarantine: {QUARANTINE_DIR}")
        print()

    files_scanned = 0
    skipped = 0
    errors = 0
    findings: List[Finding] = []
    seen_files = set()

    for path in iter_files(roots, include_deps, include_git, follow_symlinks):
        try:
            resolved = path.resolve()
        except OSError:
            skipped += 1
            continue
        if str(resolved) in exclude_resolved or str(resolved) in seen_files:
            continue
        seen_files.add(str(resolved))

        try:
            file_findings = scan_file(path, max_bytes)
        except (OSError, PermissionError):
            errors += 1
            continue
        if file_findings:
            findings.extend(file_findings)
        files_scanned += 1
        if not as_json and files_scanned % 500 == 0:
            print(f"  ... {files_scanned} files scanned, {len(findings)} findings", end="\r")

    findings = dedupe_findings(findings)
    findings.sort(key=lambda f: f.sort_key())
    for idx, finding in enumerate(findings, 1):
        finding.id = f"F{idx:03d}"

    report = build_report(roots, files_scanned, skipped, errors, findings, started)

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print()
        print(f"{BOLD}Scan complete{RESET} — {files_scanned} files, {skipped} skipped, {errors} errors")
        counts = report["counts"]
        print(
            "Findings: "
            + ", ".join(
                f"{sev}={counts.get(sev, 0)}"
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            )
        )
        print()
        if findings:
            print(color(f"VERDICT: {report['verdict']}", report["verdict_level"], use_color))
            print()
            for f in findings:
                print(color(f"[{f.id}] {f.severity} — {f.title}", f.severity, use_color))
                print(f"  File: {f.path}" + (f" (line {f.line})" if f.line else ""))
                print(f"  Type: {f.category}")
                print(f"  Evidence: {f.evidence}")
                print(f"  SHA256: {f.sha256}")
                print(f"  Action: {f.action}")
                print()
        else:
            print(color(f"VERDICT: {report['verdict']}", "INFO", use_color))
            print("No known malware indicators were found. This is not a guarantee of cleanliness.")
            print("Continue with normal security hygiene and re-scan after updates.")

    if report_path:
        rp = Path(report_path).expanduser()
        if rp.suffix.lower() == ".md":
            write_markdown_report(report, rp)
        else:
            write_json_report(report, rp)
        if not as_json:
            print(f"Report saved: {rp}")

    if quarantine_enabled:
        quarantine_findings(findings, assume_yes, min_quarantine, use_color)

    return findings, report


def quarantine_findings(findings: List[Finding], assume_yes: bool, min_severity: str, use_color: bool) -> None:
    threshold = SEVERITY_ORDER.get(min_severity.upper(), SEVERITY_ORDER["HIGH"])
    candidates = [
        f for f in findings
        if f.quarantinable and SEVERITY_ORDER.get(f.severity, 0) >= threshold
    ]
    if not candidates:
        print("No quarantinable findings at or above the selected severity.")
        return

    q = Quarantine()
    for finding in candidates:
        path = Path(finding.path)
        if not path.exists():
            print(f"Skip (missing): {path}")
            continue
        answer = "y" if assume_yes else input(
            f"Quarantine {color(finding.severity, finding.severity, use_color)} {path}? [y/N/a/q] "
        ).strip().lower()
        if answer == "q":
            break
        if answer == "a":
            assume_yes = True
            answer = "y"
        if answer != "y":
            print(f"  kept: {path}")
            continue
        try:
            record = q.add(path, finding)
            print(f"  quarantined: {record['id']} -> {record['quarantine_path']}")
        except Exception as exc:
            print(f"  ERROR quarantining {path}: {exc}")


# ---------------------------------------------------------------------------
# Menu
# ---------------------------------------------------------------------------

def menu() -> None:
    use_color = sys.stdout.isatty()
    while True:
        print()
        print(f"{BOLD}{APP_NAME} {APP_VERSION}{RESET}")
        print("1) Scan a folder")
        print("2) Scan and quarantine critical/high findings")
        print("3) List quarantine")
        print("4) Restore a quarantined file")
        print("5) Permanently delete a quarantined file")
        print("6) Exit")
        choice = input("Choose [1-6]: ").strip()
        if choice == "6":
            return
        if choice in ("1", "2"):
            path = input("Path to scan (default .): ").strip() or "."
            run_scan(
                [path], [], False, False, DEFAULT_MAX_BYTES, use_color,
                False, None, choice == "2", False, DEFAULT_MIN_QUARANTINE, False,
            )
        elif choice == "3":
            Quarantine().print_list()
        elif choice == "4":
            qid = input("Quarantine ID: ").strip()
            try:
                original = Quarantine().restore(qid)
                print(f"Restored to {original}")
            except Exception as exc:
                print(f"ERROR: {exc}")
        elif choice == "5":
            qid = input("Quarantine ID: ").strip()
            confirm = input(f"Permanently delete {qid}? [y/N] ").strip().lower()
            if confirm == "y":
                try:
                    Quarantine().purge(qid)
                    print("Deleted.")
                except Exception as exc:
                    print(f"ERROR: {exc}")
        else:
            print("Invalid choice.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberscan.py",
        description="Defensive malware/IOC scanner. Scanned files are never executed.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan files and report findings")
    scan.add_argument("paths", nargs="*", default=[], help="files or directories to scan")
    scan.add_argument("--path", dest="path_opts", action="append", default=[], help="file or directory to scan (repeatable)")
    scan.add_argument("--exclude", action="append", default=[], help="path to exclude (repeatable)")
    scan.add_argument("--include-deps", action="store_true", help="also scan node_modules/vendor/dist")
    scan.add_argument("--include-git", action="store_true", help="also scan .git directories")
    scan.add_argument("--follow-symlinks", action="store_true", help="follow symlinks")
    scan.add_argument("--max-size", type=int, default=DEFAULT_MAX_BYTES // (1024 * 1024), help="max file size in MB (default 25)")
    scan.add_argument("--json", action="store_true", dest="as_json", help="print JSON report")
    scan.add_argument("--report", default=None, help="write report (.json or .md)")
    scan.add_argument("--quarantine", action="store_true", help="interactively quarantine critical/high findings")
    scan.add_argument("--yes", action="store_true", help="quarantine all eligible findings without prompts")
    scan.add_argument("--min-quarantine", default=DEFAULT_MIN_QUARANTINE, choices=["CRITICAL", "HIGH", "MEDIUM"], help="minimum severity to quarantine")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI color")

    lst = sub.add_parser("list", help="list quarantined files")
    lst.set_defaults(command="list")

    restore = sub.add_parser("restore", help="restore a quarantined file")
    restore.add_argument("id", help="quarantine ID")

    purge = sub.add_parser("purge", help="permanently delete a quarantined file")
    purge.add_argument("id", nargs="?", help="quarantine ID")
    purge.add_argument("--all", action="store_true", help="delete all quarantined files")
    purge.add_argument("--yes", action="store_true", help="confirm permanent deletion")

    sub.add_parser("menu", help="interactive menu")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        menu()
        return 0

    if args.command == "menu":
        menu()
        return 0

    if args.command == "scan":
        use_color = not args.no_color and sys.stdout.isatty()
        scan_paths = list(args.paths or []) + list(getattr(args, "path_opts", []) or [])
        if not scan_paths:
            scan_paths = ["."]
        run_scan(
            scan_paths,
            args.exclude,
            args.include_deps,
            args.include_git,
            max(1, args.max_size) * 1024 * 1024,
            use_color,
            args.as_json,
            args.report,
            args.quarantine,
            args.yes,
            args.min_quarantine,
            args.follow_symlinks,
        )
        return 0

    if args.command == "list":
        Quarantine().print_list()
        return 0

    if args.command == "restore":
        try:
            original = Quarantine().restore(args.id)
            print(f"Restored to {original}")
            return 0
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    if args.command == "purge":
        q = Quarantine()
        if args.all:
            if not args.yes:
                print("Refusing to delete all without --yes.", file=sys.stderr)
                return 1
            print(f"Deleted {q.purge_all()} item(s).")
            return 0
        if not args.id:
            print("Provide an ID or --all.", file=sys.stderr)
            return 1
        if not args.yes:
            print("Refusing permanent deletion without --yes.", file=sys.stderr)
            return 1
        try:
            q.purge(args.id)
            print("Deleted.")
            return 0
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
