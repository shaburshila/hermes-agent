import json
from pathlib import Path

import pytest

from tools import security_review_tools as security


def _projects_root(tmp_path: Path) -> Path:
    root = tmp_path / "projects"
    root.mkdir()
    (root / "safe").mkdir()
    (root / "safe" / "README.md").write_text("ok", encoding="utf-8")
    return root


def test_resolve_project_rejects_traversal_and_symlink_escape(tmp_path):
    root = _projects_root(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "escape").symlink_to(outside, target_is_directory=True)

    assert security.resolve_project("safe", root=root) == (root / "safe").resolve()
    for name in ("..", "../safe", "/tmp", "safe/child", "escape"):
        with pytest.raises(security.SecurityReviewError):
            security.resolve_project(name, root=root)


def test_read_project_file_denies_credential_names_and_escape(tmp_path):
    root = _projects_root(tmp_path)
    project = security.resolve_project("safe", root=root)
    (project / ".env").write_text("SECRET=x", encoding="utf-8")
    (project / "link").symlink_to(tmp_path / "outside", target_is_directory=True)

    assert security.read_project_file("safe", "README.md", root=root) == "ok"
    for filepath in (".env", "../README.md", "/etc/passwd", "link/token"):
        with pytest.raises(security.SecurityReviewError):
            security.read_project_file("safe", filepath, root=root)


@pytest.mark.parametrize("filepath", [
    "config.env", "private.pem", "id_rsa.pub", "secrets.json", "nested/production.env",
])
def test_read_project_file_denies_credential_variants(tmp_path, filepath):
    root = _projects_root(tmp_path)
    target = root / "safe" / filepath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("SECRET=x", encoding="utf-8")

    with pytest.raises(security.SecurityReviewError, match="credential-like"):
        security.read_project_file("safe", filepath, root=root)


def test_scanner_command_is_fixed_no_network_read_only_and_allowlisted(tmp_path, monkeypatch):
    root = _projects_root(tmp_path)
    monkeypatch.setitem(
        security.SCANNER_SPECS,
        "semgrep",
        security.ScannerSpec("registry.example/semgrep@sha256:" + "a" * 64, ("semgrep", "--config=auto", "--json", ".")),
    )
    command = security.build_scanner_command("safe", "semgrep", root=root)

    assert command[:3] == ["docker", "run", "--rm"]
    assert "--network=none" in command
    assert "--read-only" in command
    assert any(arg.endswith(":/workspace:ro") for arg in command)
    assert "--cpus=1.0" in command
    assert "--memory=1g" in command
    with pytest.raises(security.SecurityReviewError):
        security.build_scanner_command("safe", "shell", root=root)


def test_assess_findings_blocks_high_and_creates_medium_follow_up():
    findings = [
        {"severity": "low", "location": "a.py:1", "evidence": "x", "remediation": "fix"},
        {"severity": "medium", "location": "b.py:2", "evidence": "y", "remediation": "fix"},
        {"severity": "high", "location": "c.py:3", "evidence": "z", "remediation": "fix"},
    ]
    result = security.assess_findings(findings)

    assert result["blocking"] is True
    assert result["follow_up_required"] is True
    assert [item["status"] for item in result["findings"]] == ["accepted", "follow_up_required", "blocking"]


def test_finding_serialization_exposes_lifecycle_and_requires_complete_exception():
    finding = security.SecurityFinding.from_dict(
        {
            "severity": "critical",
            "location": "app.py:1",
            "evidence": "unsafe call",
            "remediation": "validate input",
        }
    )

    serialized = finding.to_dict()
    assert serialized["status"] == "blocking"
    assert serialized["blocking"] is True
    assert serialized["escalation"] == "block_task"

    with pytest.raises(security.SecurityReviewError):
        security.SecurityFinding.from_dict(
            {
                "severity": "high",
                "location": "app.py:2",
                "evidence": "unsafe call",
                "remediation": "validate input",
                "exception": {"owner": "security"},
            }
        )


def test_mvp_scanner_images_are_exactly_allowlisted_and_digest_pinned(tmp_path):
    root = _projects_root(tmp_path)
    assert set(security.SCANNER_SPECS) == {"semgrep", "gitleaks", "npm-audit"}
    assert "pip-audit" not in security.SCANNER_SPECS
    for scanner, spec in security.SCANNER_SPECS.items():
        assert spec.image is not None
        assert "@sha256:" in spec.image
        assert security.build_scanner_command("safe", scanner, root=root)[-len(spec.argv):] == list(spec.argv)


def test_security_toolset_is_minimal_and_excludes_mutation_and_mcp():
    from toolsets import resolve_toolset

    tools = set(resolve_toolset("security_review"))
    assert {"security_list_projects", "security_read_file", "security_git_inspect", "security_run_scanner", "security_assess_findings"} <= tools
    assert not tools & {"terminal", "process", "write_file", "patch", "mcp", "cronjob", "memory", "delegate_task"}
