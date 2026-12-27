"""Customer-side local repository scanner runner (never uploads raw source code)."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from raktrix_agent.sanitizer import sanitize_outbound_finding


def _resolve_bin(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin"
    for candidate in (local_bin / name, local_bin / f"{name}.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


def run_local_scan(target_dir: Path, approved_config: dict[str, Any]) -> dict[str, Any]:
    """Run locally available scanners obeying approved_config and redact before returning."""
    if not target_dir.is_dir():
        raise ValueError(f"Target directory does not exist: {target_dir}")

    findings: list[dict[str, Any]] = []
    scanner_status: dict[str, str] = {}

    # 1. Gitleaks local secret check
    if approved_config.get("enable_gitleaks", True):
        gl_bin = _resolve_bin("gitleaks")
        if not gl_bin:
            scanner_status["gitleaks"] = "binary_unavailable"
        else:
            with tempfile.TemporaryDirectory(prefix="rk_agent_gl_") as tmp:
                out_file = Path(tmp) / "gl.json"
                proc = subprocess.run(
                    [
                        gl_bin,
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
                if proc.returncode in (0, 1) and out_file.exists():
                    scanner_status["gitleaks"] = "completed"
                    for item in json.loads(out_file.read_text(encoding="utf-8") or "[]"):
                        findings.append(
                            sanitize_outbound_finding(
                                {
                                    "title": f"Local secret match ({item.get('RuleID', 'secret')})",
                                    "description": "Gitleaks detected a potential credential locally.",
                                    "category": "secret_exposure",
                                    "severity": "critical",
                                    "scanner_source": "gitleaks",
                                    "rule_id": item.get("RuleID"),
                                    "file_path": item.get("File"),
                                    "line_number": item.get("StartLine"),
                                    "code_snippet_redacted": item.get("Secret") or item.get("Match"),
                                }
                            )
                        )
                else:
                    scanner_status["gitleaks"] = "failed"

    # 2. Semgrep local SAST check
    if approved_config.get("enable_semgrep", True):
        sg_bin = _resolve_bin("semgrep")
        if not sg_bin:
            scanner_status["semgrep"] = "binary_unavailable"
        else:
            rules_path = (
                Path(__file__).resolve().parents[2]
                / "backend"
                / "app"
                / "scanners"
                / "rules"
                / "owasp_core.yaml"
            )
            env = os.environ.copy()
            env["SEMGREP_SEND_METRICS"] = "off"
            env["PYTHONUTF8"] = "1"
            config_arg = str(rules_path) if rules_path.is_file() else "auto"
            proc = subprocess.run(
                [
                    sg_bin,
                    "scan",
                    "--config",
                    config_arg,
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
            if proc.returncode in (0, 1):
                scanner_status["semgrep"] = "completed"
                payload = json.loads(proc.stdout or "{}")
                for res in payload.get("results", []):
                    extra = res.get("extra", {})
                    findings.append(
                        sanitize_outbound_finding(
                            {
                                "title": f"SAST: {str(res.get('check_id', 'rule')).split('.')[-1]}",
                                "description": str(extra.get("message") or "SAST match"),
                                "category": "sast",
                                "severity": "high"
                                if str(extra.get("severity", "")).upper() == "ERROR"
                                else "medium",
                                "scanner_source": "semgrep",
                                "rule_id": res.get("check_id"),
                                "file_path": res.get("path"),
                                "line_number": (res.get("start") or {}).get("line"),
                                "code_snippet_redacted": extra.get("lines"),
                            }
                        )
                    )
            else:
                scanner_status["semgrep"] = "failed"

    # 3. Trivy local dependency/IaC check
    if approved_config.get("enable_trivy", True):
        tv_bin = _resolve_bin("trivy")
        if not tv_bin:
            scanner_status["trivy"] = "binary_unavailable"
        else:
            proc = subprocess.run(
                [tv_bin, "fs", "--format", "json", "--quiet", str(target_dir)],
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
                check=False,
            )
            if proc.returncode == 0:
                scanner_status["trivy"] = "completed"
                payload = json.loads(proc.stdout or "{}")
                for r in payload.get("Results", []):
                    for v in r.get("Vulnerabilities") or []:
                        findings.append(
                            sanitize_outbound_finding(
                                {
                                    "title": f"{v.get('VulnerabilityID')}: {v.get('PkgName')}",
                                    "description": str(v.get("Title") or "Dependency CVE"),
                                    "category": "dependency_cve",
                                    "severity": str(v.get("Severity", "medium")).lower(),
                                    "scanner_source": "trivy",
                                    "rule_id": v.get("VulnerabilityID"),
                                    "file_path": r.get("Target"),
                                }
                            )
                        )
            else:
                scanner_status["trivy"] = "failed"

    return {
        "scanner_status": scanner_status,
        "findings": findings,
    }
