"""Restricted, read-only project inspection tools for the security profile.

The tool handlers intentionally do not expose an arbitrary shell, arbitrary
paths, credentials, or a network-capable scanner.  Every project path is
resolved under the fixed projects root before it is used.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from tools.registry import registry, tool_error

PROJECTS_ROOT = Path("/home/shaburshila/projects")
_CREDENTIAL_NAMES = frozenset({
    ".env", "auth.json", "credentials", "credential", "id_rsa", "id_ed25519",
    ".npmrc", ".pypirc", "secrets.yml", "secrets.yaml",
})


def _is_credential_path(relative: Path) -> bool:
    """Reject common credential files, including environment/key variants."""
    for part in relative.parts:
        name = part.lower()
        if (
            name in _CREDENTIAL_NAMES
            or name.startswith(".env")
            or name.endswith(".env")
            or name.startswith("id_rsa")
            or name.startswith("id_ed25519")
            or "credential" in name
            or "secret" in name
            or name.endswith((".pem", ".key", ".p12", ".pfx"))
        ):
            return True
    return False


class SecurityReviewError(ValueError):
    """Input violates the security-review read-only capability boundary."""


@dataclass(frozen=True)
class ScannerSpec:
    """A scanner may run only from an operator-approved, digest-pinned image."""

    image: str | None
    argv: tuple[str, ...]


# MVP scanner images are digest-pinned and must be locally preloaded. Tags are
# never accepted because they are mutable and Docker must not pull them.
SCANNER_SPECS = {
    "semgrep": ScannerSpec("returntocorp/semgrep@sha256:0cd75960cfec2215ff734a4f6379bbbb6edb82de0c24593dd0a70ec65e9860a9", ("semgrep", "--config=auto", "--json", ".")),
    "gitleaks": ScannerSpec("zricethezav/gitleaks@sha256:b5918eb91b8d2473cec722f066abb4352e4ffdc4ec9f4283ec143aba9ec9ebc4", ("gitleaks", "detect", "--no-git", "--report-format", "json", ".")),
    "npm-audit": ScannerSpec("node@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944", ("npm", "audit", "--json", "--offline")),
}


@dataclass(frozen=True)
class SecurityFinding:
    severity: str
    location: str
    evidence: str
    remediation: str
    exception: dict[str, str] | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SecurityFinding":
        if not isinstance(raw, dict):
            raise SecurityReviewError("finding must be an object")
        severity = str(raw.get("severity", "")).lower()
        if severity not in {"critical", "high", "medium", "low"}:
            raise SecurityReviewError("severity must be critical, high, medium, or low")
        location, evidence, remediation = (raw.get(key) for key in ("location", "evidence", "remediation"))
        if not all(isinstance(value, str) and value.strip() for value in (location, evidence, remediation)):
            raise SecurityReviewError("finding location, evidence, and remediation are required")
        exception = raw.get("exception")
        if exception is not None:
            required = {"owner", "reason", "expires_at"}
            if not isinstance(exception, dict) or set(exception) != required or not all(isinstance(exception[key], str) and exception[key].strip() for key in required):
                raise SecurityReviewError("exception requires non-empty owner, reason, and expires_at")
            exception = {key: exception[key] for key in sorted(required)}
        return cls(severity, str(location), str(evidence), str(remediation), exception)

    def to_dict(self) -> dict[str, Any]:
        status = "blocking" if self.severity in {"critical", "high"} else "follow_up_required" if self.severity == "medium" else "accepted"
        result: dict[str, Any] = {
            "severity": self.severity, "location": self.location, "evidence": self.evidence,
            "remediation": self.remediation, "status": status, "blocking": status == "blocking",
            "escalation": "block_task" if status == "blocking" else "create_follow_up" if status == "follow_up_required" else "none",
        }
        if self.exception is not None:
            result["exception"] = self.exception
        return result


def _projects_root(root: Path | None = None) -> Path:
    try:
        resolved = (root or PROJECTS_ROOT).resolve(strict=True)
    except OSError as exc:
        raise SecurityReviewError("configured projects root is unavailable") from exc
    if not resolved.is_dir():
        raise SecurityReviewError("configured projects root is not a directory")
    return resolved


def _under(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_project(project: str, *, root: Path | None = None) -> Path:
    """Resolve one direct project child, rejecting traversal and symlink escape."""
    if not isinstance(project, str) or not project or project in {".", ".."}:
        raise SecurityReviewError("project must be a non-empty direct child name")
    candidate_name = Path(project)
    if candidate_name.name != project or candidate_name.is_absolute() or "/" in project or "\\" in project:
        raise SecurityReviewError("project must be a direct child name without path separators")
    allowed_root = _projects_root(root)
    try:
        resolved = (allowed_root / project).resolve(strict=True)
    except OSError as exc:
        raise SecurityReviewError("project does not exist") from exc
    if not resolved.is_dir() or not _under(resolved, allowed_root):
        raise SecurityReviewError("project escapes the allowed projects root")
    return resolved


def _resolve_file(project: str, filepath: str, *, root: Path | None = None) -> Path:
    if not isinstance(filepath, str) or not filepath or Path(filepath).is_absolute():
        raise SecurityReviewError("filepath must be a non-empty relative path")
    relative = Path(filepath)
    if ".." in relative.parts:
        raise SecurityReviewError("filepath traversal is forbidden")
    if _is_credential_path(relative):
        raise SecurityReviewError("credential-like files are forbidden")
    base = resolve_project(project, root=root)
    try:
        resolved = (base / relative).resolve(strict=True)
    except OSError as exc:
        raise SecurityReviewError("file does not exist") from exc
    if not resolved.is_file() or not _under(resolved, base):
        raise SecurityReviewError("file escapes the selected project")
    return resolved


def read_project_file(project: str, filepath: str, *, root: Path | None = None) -> str:
    path = _resolve_file(project, filepath, root=root)
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise SecurityReviewError("unable to read file") from exc


def build_scanner_command(project: str, scanner: str, *, root: Path | None = None) -> list[str]:
    target = resolve_project(project, root=root)
    try:
        spec = SCANNER_SPECS[scanner]
    except KeyError as exc:
        raise SecurityReviewError(f"scanner must be one of: {', '.join(sorted(SCANNER_SPECS))}") from exc
    if spec.image is None:
        raise SecurityReviewError(f"{scanner} requires an approved preloaded image before it can run")
    # Closed argv: no user-supplied Docker/scanner args, no network, and only
    # a read-only mount of the verified project.
    return [
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cpus=1.0", "--memory=1g", "--pids-limit=256",
        "--security-opt=no-new-privileges", "--cap-drop=ALL",
        "-v", f"{target}:/workspace:ro", "-w", "/workspace", spec.image, *spec.argv,
    ]


def assess_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(findings, list):
        raise SecurityReviewError("findings must be an array")
    normalized = [SecurityFinding.from_dict(finding).to_dict() for finding in findings]
    return {
        "findings": normalized,
        "blocking": any(item["blocking"] for item in normalized),
        "follow_up_required": any(item["status"] == "follow_up_required" for item in normalized),
    }


def _json_error(exc: Exception) -> str:
    return tool_error(str(exc))


def _list_projects(_args: dict[str, Any], **_kwargs: Any) -> str:
    try:
        root = _projects_root()
        projects = sorted(p.name for p in root.iterdir() if p.is_dir() and _under(p.resolve(), root))
        return json.dumps({"projects": projects})
    except (OSError, SecurityReviewError) as exc:
        return _json_error(exc)


def _read_file(args: dict[str, Any], **_kwargs: Any) -> str:
    try:
        return json.dumps({"content": read_project_file(args.get("project", ""), args.get("filepath", ""))})
    except SecurityReviewError as exc:
        return _json_error(exc)


def _git_inspect(args: dict[str, Any], **_kwargs: Any) -> str:
    try:
        project = resolve_project(args.get("project", ""))
        command = args.get("command", "status")
        fixed = {
            "status": ["git", "status", "--short"],
            "head": ["git", "log", "-1", "--format=%H%n%s"],
            "branches": ["git", "branch", "--no-color"],
        }
        if command not in fixed:
            raise SecurityReviewError("command must be status, head, or branches")
        result = subprocess.run(fixed[command], cwd=project, text=True, capture_output=True, timeout=15, check=False, env={"PATH": os.environ.get("PATH", "")})
        return json.dumps({"command": command, "exit_code": result.returncode, "output": result.stdout[-20000:], "error": result.stderr[-4000:]})
    except (OSError, SecurityReviewError, subprocess.TimeoutExpired) as exc:
        return _json_error(exc)


def _run_scanner(args: dict[str, Any], **_kwargs: Any) -> str:
    try:
        scanner = args.get("scanner", "")
        command = build_scanner_command(args.get("project", ""), scanner)
        result = subprocess.run(command, text=True, capture_output=True, timeout=300, check=False)
        return json.dumps({"scanner": scanner, "exit_code": result.returncode, "output": result.stdout[-50000:], "error": result.stderr[-10000:], "command_policy": "fixed-no-network-read-only"})
    except (OSError, SecurityReviewError, subprocess.TimeoutExpired) as exc:
        return _json_error(exc)


def _assess_findings(args: dict[str, Any], **_kwargs: Any) -> str:
    try:
        return json.dumps(assess_findings(args.get("findings", [])))
    except SecurityReviewError as exc:
        return _json_error(exc)


def _schema(name: str, description: str, properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"name": name, "description": description, "parameters": {"type": "object", "properties": properties, "required": required, "additionalProperties": False}}


registry.register("security_list_projects", "security_review", _schema("security_list_projects", "List direct projects under the configured read-only root.", {}, []), _list_projects)
registry.register("security_read_file", "security_review", _schema("security_read_file", "Read a non-credential file inside one selected project.", {"project": {"type": "string"}, "filepath": {"type": "string"}}, ["project", "filepath"]), _read_file)
registry.register("security_git_inspect", "security_review", _schema("security_git_inspect", "Run one fixed read-only Git inspection command.", {"project": {"type": "string"}, "command": {"type": "string", "enum": ["status", "head", "branches"]}}, ["project", "command"]), _git_inspect)
registry.register("security_run_scanner", "security_review", _schema("security_run_scanner", "Run one allowlisted scanner in no-network read-only Docker.", {"project": {"type": "string"}, "scanner": {"type": "string", "enum": sorted(SCANNER_SPECS)}}, ["project", "scanner"]), _run_scanner)
registry.register("security_assess_findings", "security_review", _schema("security_assess_findings", "Apply severity blocking and escalation lifecycle.", {"findings": {"type": "array", "items": {"type": "object"}}}, ["findings"]), _assess_findings)
