"""Audit GitHub Actions workflows for common security anti-patterns.

Uses a tolerant line-based parser for the workflow YAML subset (no PyYAML).
Workflows are only read as text - never executed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

__version__ = "0.1.0"

UNTRUSTED_CONTEXTS = (
    "github.event.issue.title", "github.event.issue.body",
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.pull_request.head.ref", "github.event.pull_request.head.label",
    "github.event.comment.body", "github.event.review.body",
    "github.event.review_comment.body", "github.event.discussion.title",
    "github.event.discussion.body", "github.head_ref",
    "github.event.commits", "github.event.head_commit.message",
    "github.event.head_commit.author", "github.event.workflow_run.head_branch",
)
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
RUN_RE = re.compile(r"^(\s*)-?\s*run:\s*(.*)$")
PERMISSIONS_RE = re.compile(r"^(\s*)permissions:\s*(.*)$")
RUNS_ON_RE = re.compile(r"^\s*runs-on:\s*(.+)$")
REF_RE = re.compile(r"^\s*ref:\s*(.+)$")
TRIGGER_RE = re.compile(r"\b(pull_request_target|pull_request|push|workflow_dispatch|"
                        r"schedule|release|issues|issue_comment|workflow_run)\b")
SEVERITY_WEIGHT = {"critical": 30, "high": 18, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

FIXES = {
    "script-injection": "Pass the value through an env: variable and quote it:\n"
                        "      env:\n        TITLE: ${{ github.event.issue.title }}\n"
                        "      run: echo \"$TITLE\"",
    "pr-target-checkout": "Do not check out PR head code in pull_request_target. "
                          "Split into a pull_request workflow, or check out the base ref only.",
    "unpinned-action": "Pin to a full commit SHA: uses: owner/action@<40-char-sha>  # vX.Y.Z",
    "missing-permissions": "Add least-privilege permissions at the top level:\n"
                           "permissions:\n  contents: read",
    "excessive-permissions": "Replace write-all with the specific scopes needed, e.g.:\n"
                             "permissions:\n  contents: read",
    "secret-echo": "Never echo secrets. Pass them via env: to the tool that needs them; "
                   "GitHub masking is not a guarantee.",
    "self-hosted-pr": "Use GitHub-hosted runners for pull_request triggers, or require "
                      "approval for fork PRs before self-hosted jobs run.",
    "curl-pipe-shell": "Download the script, verify a pinned checksum, then run it - "
                       "never pipe curl/wget straight into a shell.",
}


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    file: str
    line: int
    evidence: str
    fix: str


@dataclass
class Workflow:
    path: Path
    lines: list[str]
    triggers: set[str] = field(default_factory=set)
    run_lines: list[tuple[int, str]] = field(default_factory=list)  # (lineno, text)


def parse_workflow(path: Path) -> Workflow:
    """Tolerant line-based parse: triggers, run: commands (incl. block scalars)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    wf = Workflow(path=path, lines=lines)
    in_on = False
    on_indent = 0
    run_block_indent: int | None = None
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        # --- triggers -----------------------------------------------------
        if re.match(r"^['\"]?on['\"]?\s*:", line):
            in_on = True
            on_indent = indent
            for trigger in TRIGGER_RE.findall(line.split(":", 1)[1]):
                wf.triggers.add(trigger)
            continue
        if in_on:
            if stripped and indent <= on_indent:
                in_on = False
            else:
                for trigger in TRIGGER_RE.findall(line):
                    wf.triggers.add(trigger)
        # --- run: commands -------------------------------------------------
        if run_block_indent is not None:
            if stripped and indent <= run_block_indent:
                run_block_indent = None
            elif stripped:
                wf.run_lines.append((lineno, stripped))
                continue
        match = RUN_RE.match(line)
        if match:
            value = match.group(2).strip()
            if value in ("|", ">", "|-", ">-", "|+", ">+"):
                run_block_indent = len(match.group(1))
            elif value:
                wf.run_lines.append((lineno, value))
    return wf


def audit(path: Path) -> list[Finding]:
    wf = parse_workflow(path)
    findings: list[Finding] = []

    def add(rule: str, title: str, severity: str, line: int, evidence: str) -> None:
        findings.append(Finding(rule, title, severity, str(path), line,
                                evidence.strip()[:160], FIXES[rule]))

    has_permissions = False
    checkout_refs: list[tuple[int, str]] = []
    for lineno, line in enumerate(wf.lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        perm = PERMISSIONS_RE.match(line)
        if perm:
            has_permissions = True
            if "write-all" in perm.group(2):
                add("excessive-permissions", "permissions: write-all grants every scope",
                    "high", lineno, line)
        if re.search(r"^\s*permissions:\s*write-all", line) or stripped == "write-all":
            pass  # handled above / nested form below
        if re.match(r"^\s+[a-z-]+:\s*write\s*$", line) and "contents: write" in line:
            pass  # a single write scope is sometimes legitimate; not flagged
        uses = USES_RE.match(line)
        if uses:
            ref = uses.group(1)
            if not ref.startswith(("./", "../", "docker://")):
                if "@" not in ref:
                    add("unpinned-action", f"Action '{ref}' has no version ref",
                        "medium", lineno, line)
                else:
                    version = ref.rsplit("@", 1)[1]
                    if not SHA_RE.match(version):
                        add("unpinned-action",
                            f"Action '{ref}' is not pinned to a full commit SHA",
                            "medium", lineno, line)
        ref_match = REF_RE.match(line)
        if ref_match:
            checkout_refs.append((lineno, ref_match.group(1)))
        runs_on = RUNS_ON_RE.match(line)
        if runs_on and "self-hosted" in runs_on.group(1):
            if wf.triggers & {"pull_request", "pull_request_target"}:
                add("self-hosted-pr",
                    "Self-hosted runner used with a pull-request trigger",
                    "high", lineno, line)
    if not has_permissions:
        add("missing-permissions",
            "No permissions block - GITHUB_TOKEN gets default (broad) scopes",
            "medium", 1, wf.lines[0] if wf.lines else "")
    if "pull_request_target" in wf.triggers:
        for lineno, ref in checkout_refs:
            if re.search(r"pull_request\.head|github\.head_ref|head\.sha|head\.ref", ref):
                add("pr-target-checkout",
                    "pull_request_target checks out untrusted PR head code (pwn request)",
                    "critical", lineno, wf.lines[lineno - 1])
    for lineno, command in wf.run_lines:
        for context in UNTRUSTED_CONTEXTS:
            if context in command and "${{" in command:
                add("script-injection",
                    f"Untrusted context '{context}' interpolated directly in run:",
                    "critical", lineno, command)
                break
        if re.search(r"\b(?:echo|printf|cat)\b[^\n]*\$\{\{\s*secrets\.", command):
            add("secret-echo", "Secret echoed in run: step", "high", lineno, command)
        if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", command):
            add("curl-pipe-shell", "curl/wget piped directly into a shell",
                "high", lineno, command)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.line))
    return findings


def score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    score = max(0, 100 - sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 55 else "D" if score >= 35 else "F")
    return score, grade


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for base in paths:
        if base.is_file():
            files.append(base)
        elif base.is_dir():
            workflow_dir = base / ".github" / "workflows"
            search = workflow_dir if workflow_dir.is_dir() else base
            files.extend(sorted(p for p in search.rglob("*")
                                if p.is_file() and p.suffix.lower() in (".yml", ".yaml")))
    seen: set[Path] = set()
    unique = []
    for p in files:
        key = p.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def scan(paths: list[Path]) -> dict:
    files = collect(paths)
    per_file = []
    all_findings: list[Finding] = []
    for path in files:
        findings = audit(path)
        all_findings.extend(findings)
        score, grade = score_and_grade(findings)
        per_file.append({"file": str(path), "score": score, "grade": grade,
                         "findings": [asdict(f) for f in findings]})
    score, grade = score_and_grade(all_findings)
    counts = {sev: sum(1 for f in all_findings if f.severity == sev)
              for sev in SEVERITY_WEIGHT}
    return {"tool": "actionshield", "version": __version__,
            "files_scanned": [str(p) for p in files],
            "score": score, "grade": grade, "counts": counts,
            "workflows": per_file,
            "findings": [asdict(f) for f in all_findings]}


def render_text(report: dict) -> str:
    lines = [f"ActionShield {report['version']} - scanned {len(report['files_scanned'])} workflow(s)",
             f"Overall grade: {report['grade']} ({report['score']}/100)",
             "Findings: " + ", ".join(f"{k}={v}" for k, v in report["counts"].items()), ""]
    if not report["findings"]:
        lines.append("No findings. Workflows look hardened.")
    for wf in report["workflows"]:
        lines.append(f"{wf['file']} - grade {wf['grade']} ({wf['score']}/100)")
        for f in wf["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['rule']}: {f['title']}")
            lines.append(f"    {f['file']}:{f['line']}")
            lines.append(f"    evidence: {f['evidence']}")
            lines.append(f"    fix: {f['fix']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="actionshield",
        description="Audit GitHub Actions workflows for script injection, pwn requests, "
                    "unpinned actions, excessive permissions and more. Read-only.")
    parser.add_argument("paths", nargs="*", default=["."],
                        help="Workflow file(s) or repo directory containing .github/workflows "
                             "(default: current directory)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths = [Path(p) for p in args.paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        print(f"error: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    report = scan(paths)
    if not report["files_scanned"]:
        print("error: no workflow files found", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render_text(report))
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
