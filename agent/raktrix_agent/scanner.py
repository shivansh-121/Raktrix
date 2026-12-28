"""Customer-side local repository scanner runner (never uploads raw source code)."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from raktrix_agent.sanitizer import sanitize_outbound_finding

_PACKAGE_RULES_FILE = Path(__file__).resolve().parent / "rules" / "owasp_core.yaml"
_REPO_RULES_FILE = (
    Path(__file__).resolve().parents[2]
    / "backend"
    / "app"
    / "scanners"
    / "rules"
    / "owasp_core.yaml"
)


def _resolve_bin(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin"
    for candidate in (local_bin / name, local_bin / f"{name}.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


def _resolve_rules_file() -> Path | None:
    env_path = os.environ.get("RAKTRIX_SEMGREP_RULES", "").strip()
    candidates = [Path(env_path)] if env_path else []
    candidates.extend([_PACKAGE_RULES_FILE, _REPO_RULES_FILE])
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _mask_secret(value: Any) -> str:
    if not isinstance(value, str):
        return "[REDACTED_LOCAL_SECRET]"
    cleaned = value.strip()
    if len(cleaned) <= 6:
        return "[REDACTED_LOCAL_SECRET]"
    return f"{cleaned[:2]}***[REDACTED_LOCAL_SECRET]***{cleaned[-2:]}"


def _normalize_severity(raw: Any, fallback: str = "medium") -> str:
    value = str(raw or "").strip().lower()
    if value in ("critical", "high", "medium", "low"):
        return value
    if value == "error":
        return "high"
    if value == "warning":
        return "medium"
    if value == "info":
        return "low"
    return fallback


def _scan_gitleaks(binary: str, target_dir: Path, findings: list[dict[str, Any]]) -> str:
    try:
        with tempfile.TemporaryDirectory(prefix="rk_agent_gl_") as tmp:
            out_file = Path(tmp) / "gl.json"
            proc = subprocess.run(
                [
                    binary,
                    "detect",
                    "--source",
                    str(target_dir),
                    "--no-git",
                    "--report-format",
                    "json",
                    "--report-path",
                    str(out_file),
                    "--exit-code",
                    "0",
                ],
                capture_output=True,
                text=True,
                timeout=120,
                shell=False,
                check=False,
            )
            if proc.returncode not in (0, 1):
                return "failed"
            if not out_file.exists():
                return "completed"
            raw_items = json.loads(out_file.read_text(encoding="utf-8") or "[]")
            if not isinstance(raw_items, list):
                return "failed"
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                start_line = item.get("StartLine")
                findings.append(
                    sanitize_outbound_finding(
                        {
                            "title": f"Local secret match ({item.get('RuleID') or 'secret'})",
                            "description": "Gitleaks detected a potential credential locally.",
                            "category": "secret_exposure",
                            "severity": "critical",
                            "scanner_source": "gitleaks",
                            "rule_id": item.get("RuleID"),
                            "file_path": item.get("File"),
                            "line_number": start_line if isinstance(start_line, int) else None,
                            "code_snippet_redacted": _mask_secret(
                                item.get("Secret") or item.get("Match")
                            ),
                        }
                    )
                )
            return "completed"
    except Exception:
        return "failed"


def _scan_semgrep(binary: str, target_dir: Path, findings: list[dict[str, Any]]) -> str:
    rules_path = _resolve_rules_file()
    if rules_path is None:
        return "failed"
    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["PYTHONUTF8"] = "1"
    try:
        proc = subprocess.run(
            [
                binary,
                "scan",
                "--config",
                str(rules_path),
                "--json",
                "--quiet",
                "--no-git-ignore",
                str(target_dir),
            ],
            capture_output=True,
            text=True,
            timeout=180,
            shell=False,
            env=env,
            check=False,
        )
        if proc.returncode not in (0, 1):
            return "failed"
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict):
            return "failed"
        for result in payload.get("results") or []:
            if not isinstance(result, dict):
                continue
            extra = result.get("extra")
            extra = extra if isinstance(extra, dict) else {}
            start = result.get("start")
            start = start if isinstance(start, dict) else {}
            rule_id = str(result.get("check_id") or "semgrep-rule")
            raw_lines = extra.get("lines")
            line_number = start.get("line")
            findings.append(
                sanitize_outbound_finding(
                    {
                        "title": f"SAST: {rule_id.split('.')[-1]}",
                        "description": str(extra.get("message") or "SAST match"),
                        "category": "sast",
                        "severity": _normalize_severity(extra.get("severity")),
                        "scanner_source": "semgrep",
                        "rule_id": rule_id,
                        "file_path": result.get("path"),
                        "line_number": line_number if isinstance(line_number, int) else None,
                        "code_snippet_redacted": str(raw_lines)[:1000] if raw_lines else None,
                    }
                )
            )
        return "completed"
    except Exception:
        return "failed"


def _scan_trivy(binary: str, target_dir: Path, findings: list[dict[str, Any]]) -> str:
    try:
        proc = subprocess.run(
            [
                binary,
                "fs",
                "--format",
                "json",
                "--scanners",
                "vuln,misconfig",
                "--quiet",
                str(target_dir),
            ],
            capture_output=True,
            text=True,
            timeout=180,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            return "failed"
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict):
            return "failed"
        for result in payload.get("Results") or []:
            if not isinstance(result, dict):
                continue
            target = result.get("Target")
            for vuln in result.get("Vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = vuln.get("VulnerabilityID")
                pkg = str(vuln.get("PkgName") or "package")
                fixed = vuln.get("FixedVersion")
                findings.append(
                    sanitize_outbound_finding(
                        {
                            "title": f"{vuln_id}: {pkg}" if vuln_id else f"Vulnerability: {pkg}",
                            "description": str(
                                vuln.get("Title")
                                or vuln.get("Description")
                                or "Dependency CVE"
                            ),
                            "category": "dependency_cve",
                            "severity": _normalize_severity(vuln.get("Severity")),
                            "scanner_source": "trivy",
                            "rule_id": vuln_id,
                            "file_path": target,
                            "remediation_guidance": (
                                f"Upgrade {pkg} to version {fixed}."
                                if fixed
                                else f"Review advisory {vuln_id} for {pkg} mitigation."
                            ),
                        }
                    )
                )
            for misconf in result.get("Misconfigurations") or []:
                if not isinstance(misconf, dict):
                    continue
                rule_id = str(misconf.get("ID") or "misconfig")
                findings.append(
                    sanitize_outbound_finding(
                        {
                            "title": str(misconf.get("Title") or rule_id),
                            "description": str(
                                misconf.get("Description") or "IaC misconfiguration"
                            ),
                            "category": "iac_misconfiguration",
                            "severity": _normalize_severity(misconf.get("Severity")),
                            "scanner_source": "trivy",
                            "rule_id": rule_id,
                            "file_path": target,
                            "remediation_guidance": str(
                                misconf.get("Resolution")
                                or "Harden infrastructure configuration."
                            ),
                        }
                    )
                )
        return "completed"
    except Exception:
        return "failed"


def run_local_scan(target_dir: Path, approved_config: dict[str, Any]) -> dict[str, Any]:
    """Run locally available scanners obeying approved_config and redact before returning."""
    if not target_dir.is_dir():
        raise ValueError(f"Target directory does not exist: {target_dir}")

    config = approved_config if isinstance(approved_config, dict) else {}
    findings: list[dict[str, Any]] = []
    scanner_status: dict[str, str] = {}

    if config.get("enable_gitleaks", True):
        gl_bin = _resolve_bin("gitleaks")
        scanner_status["gitleaks"] = (
            _scan_gitleaks(gl_bin, target_dir, findings) if gl_bin else "binary_unavailable"
        )

    if config.get("enable_semgrep", True):
        sg_bin = _resolve_bin("semgrep")
        scanner_status["semgrep"] = (
            _scan_semgrep(sg_bin, target_dir, findings) if sg_bin else "binary_unavailable"
        )

    if config.get("enable_trivy", True):
        tv_bin = _resolve_bin("trivy")
        scanner_status["trivy"] = (
            _scan_trivy(tv_bin, target_dir, findings) if tv_bin else "binary_unavailable"
        )

    return {
        "scanner_status": scanner_status,
        "findings": [sanitize_outbound_finding(item) for item in findings],
    }
