"""Real subprocess scanner integrations for Gitleaks, Semgrep, and Trivy."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.logging import get_logger
from app.models.vulnerability import VulnerabilityCategory, VulnerabilitySeverity
from app.services.ai_security import redact_sensitive_text

logger = get_logger("scanners")

RULES_FILE = Path(__file__).resolve().parent / "rules" / "owasp_core.yaml"


@dataclass
class NormalizedFinding:
    """Scanner-normalized security finding with redacted secret context."""

    title: str
    description: str
    category: VulnerabilityCategory
    severity: VulnerabilitySeverity
    scanner_source: str
    rule_id: str | None
    cve_id: str | None
    file_path: str | None
    line_number: int | None
    code_snippet_redacted: str | None
    remediation_guidance: str
    evidence_json: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        raw = "|".join(
            [
                self.scanner_source,
                self.rule_id or "",
                self.cve_id or "",
                self.file_path or "",
                str(self.line_number or 0),
            ]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class ScannerOutcome:
    """Execution status and findings from one security scanner."""

    scanner: str
    status: str  # completed | binary_unavailable | skipped | failed
    message: str
    findings: list[NormalizedFinding] = field(default_factory=list)


def redact_secret_value(secret: str | None) -> str:
    """Mask secret substrings so raw credentials are never stored or displayed."""
    if not secret:
        return "[REDACTED_SECRET]"
    cleaned = secret.strip()
    if len(cleaned) <= 6:
        return "[REDACTED_SECRET]"
    return f"{cleaned[:2]}***[REDACTED]***{cleaned[-2:]}"


def resolve_scanner_binary(configured: str) -> str | None:
    """Locate a scanner binary safely via PATH or standard user local bin."""
    found = shutil.which(configured)
    if found:
        return found
    candidate_names = [configured, f"{configured}.exe"]
    local_bin = Path.home() / ".local" / "bin"
    for name in candidate_names:
        candidate = local_bin / name
        if candidate.is_file():
            return str(candidate)
    return None


def get_scanner_availability() -> dict[str, dict[str, Any]]:
    """Report honest local availability of Gitleaks, Semgrep, and Trivy binaries."""
    return {
        "gitleaks": {
            "available": resolve_scanner_binary(settings.GITLEAKS_BINARY) is not None,
            "binary": settings.GITLEAKS_BINARY,
        },
        "semgrep": {
            "available": resolve_scanner_binary(settings.SEMGREP_BINARY) is not None,
            "binary": settings.SEMGREP_BINARY,
        },
        "trivy": {
            "available": resolve_scanner_binary(settings.TRIVY_BINARY) is not None,
            "binary": settings.TRIVY_BINARY,
        },
    }


def _relative_path(file_path: str | None, root: Path) -> str | None:
    if not file_path:
        return None
    try:
        return str(Path(file_path).resolve().relative_to(root.resolve())).replace("\\", "/")
    except Exception:
        return file_path.replace("\\", "/")


def run_gitleaks(target_path: Path) -> ScannerOutcome:
    """Execute Gitleaks secret detection against a directory and redact matched secrets."""
    binary = resolve_scanner_binary(settings.GITLEAKS_BINARY)
    if not binary:
        return ScannerOutcome(
            scanner="gitleaks",
            status="binary_unavailable",
            message="gitleaks binary not found on PATH; skipped without simulation",
        )

    with tempfile.TemporaryDirectory(prefix="raktrix_gitleaks_") as tmp_dir:
        report_file = Path(tmp_dir) / "gitleaks.json"
        cmd = [
            binary,
            "detect",
            "--source",
            str(target_path),
            "--no-git",
            "--report-format",
            "json",
            "--report-path",
            str(report_file),
            "--no-banner",
            "--exit-code",
            "0",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                shell=False,
                check=False,
            )
            if proc.returncode not in (0, 1):
                return ScannerOutcome(
                    scanner="gitleaks",
                    status="failed",
                    message=f"gitleaks exited with code {proc.returncode}",
                )
            if not report_file.exists():
                return ScannerOutcome(
                    scanner="gitleaks",
                    status="completed",
                    message="No secrets detected",
                )
            raw_items = json.loads(report_file.read_text(encoding="utf-8") or "[]")
            findings: list[NormalizedFinding] = []
            for item in raw_items:
                rule_id = str(item.get("RuleID") or "secret-leak")
                file_rel = _relative_path(item.get("File"), target_path)
                line_num = int(item.get("StartLine") or 0) or None
                masked = redact_secret_value(item.get("Secret") or item.get("Match"))
                findings.append(
                    NormalizedFinding(
                        title=f"Secret exposure detected ({rule_id})",
                        description=f"Gitleaks matched rule '{rule_id}' in {file_rel or 'repository'}.",
                        category=VulnerabilityCategory.SECRET_EXPOSURE,
                        severity=VulnerabilitySeverity.CRITICAL,
                        scanner_source="gitleaks",
                        rule_id=rule_id,
                        cve_id=None,
                        file_path=file_rel,
                        line_number=line_num,
                        code_snippet_redacted=masked,
                        remediation_guidance=(
                            "Revoke and rotate the exposed credential immediately, remove it from "
                            "source history, and inject secrets via a dedicated secrets manager."
                        ),
                        evidence_json={
                            "rule_id": rule_id,
                            "redacted_match": masked,
                            "entropy": item.get("Entropy"),
                        },
                    )
                )
            return ScannerOutcome(
                scanner="gitleaks",
                status="completed",
                message=f"Completed ({len(findings)} findings)",
                findings=findings,
            )
        except Exception as exc:
            logger.error("Gitleaks execution error", extra={"extra_fields": {"error": str(exc)}})
            return ScannerOutcome(
                scanner="gitleaks",
                status="failed",
                message=f"gitleaks execution failed: {exc}",
            )


def _map_semgrep_severity(raw: str | None) -> VulnerabilitySeverity:
    upper = (raw or "").upper()
    if upper in ("ERROR", "CRITICAL"):
        return VulnerabilitySeverity.HIGH
    if upper in ("WARNING", "MEDIUM"):
        return VulnerabilitySeverity.MEDIUM
    return VulnerabilitySeverity.LOW


def run_semgrep(target_path: Path) -> ScannerOutcome:
    """Execute Semgrep static analysis using local OWASP security rules."""
    binary = resolve_scanner_binary(settings.SEMGREP_BINARY)
    if not binary:
        return ScannerOutcome(
            scanner="semgrep",
            status="binary_unavailable",
            message="semgrep binary not found on PATH; skipped without simulation",
        )

    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["PYTHONUTF8"] = "1"

    cmd = [
        binary,
        "scan",
        "--config",
        str(RULES_FILE),
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--exclude",
        ".git",
        "--exclude",
        "node_modules",
        "--exclude",
        ".venv",
        "--exclude",
        "build",
        "--exclude",
        "dist",
        "--exclude",
        ".dart_tool",
        "--exclude",
        "Pods",
        "--exclude",
        "assets",
        str(target_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=180,
            shell=False,
            env=env,
            check=False,
        )
        if proc.returncode not in (0, 1):
            return ScannerOutcome(
                scanner="semgrep",
                status="failed",
                message=f"semgrep exited with code {proc.returncode}: {proc.stderr[:200]}",
            )
        payload = json.loads(proc.stdout or "{}")
        findings: list[NormalizedFinding] = []
        for result in payload.get("results", []):
            extra = result.get("extra", {})
            rule_id = str(result.get("check_id") or "semgrep-rule")
            file_rel = _relative_path(result.get("path"), target_path)
            start = result.get("start") or {}
            line_num = int(start.get("line") or 0) or None
            message = str(extra.get("message") or "Static security rule matched")
            lines_raw = extra.get("lines")
            raw_snippet = (
                str(lines_raw)[:300]
                if lines_raw and str(lines_raw) != "requires login"
                else None
            )
            snippet = redact_sensitive_text(raw_snippet)[0] if raw_snippet else None
            cwe = (extra.get("metadata") or {}).get("cwe")
            findings.append(
                NormalizedFinding(
                    title=f"SAST: {rule_id.split('.')[-1]}",
                    description=message,
                    category=VulnerabilityCategory.SAST,
                    severity=_map_semgrep_severity(extra.get("severity")),
                    scanner_source="semgrep",
                    rule_id=rule_id,
                    cve_id=str(cwe) if cwe else None,
                    file_path=file_rel,
                    line_number=line_num,
                    code_snippet_redacted=snippet,
                    remediation_guidance=message,
                    evidence_json={
                        "rule_id": rule_id,
                        "cwe": cwe,
                        "severity": extra.get("severity"),
                    },
                )
            )
        return ScannerOutcome(
            scanner="semgrep",
            status="completed",
            message=f"Completed ({len(findings)} findings)",
            findings=findings,
        )
    except Exception as exc:
        logger.error("Semgrep execution error", extra={"extra_fields": {"error": str(exc)}})
        return ScannerOutcome(
            scanner="semgrep",
            status="failed",
            message=f"semgrep execution failed: {exc}",
        )


def _map_trivy_severity(raw: str | None) -> VulnerabilitySeverity:
    upper = (raw or "").upper()
    if upper == "CRITICAL":
        return VulnerabilitySeverity.CRITICAL
    if upper == "HIGH":
        return VulnerabilitySeverity.HIGH
    if upper == "MEDIUM":
        return VulnerabilitySeverity.MEDIUM
    return VulnerabilitySeverity.LOW


def run_trivy(target_path: Path) -> ScannerOutcome:
    """Execute Trivy filesystem vulnerability and misconfiguration scanning."""
    binary = resolve_scanner_binary(settings.TRIVY_BINARY)
    if not binary:
        return ScannerOutcome(
            scanner="trivy",
            status="binary_unavailable",
            message="trivy binary not found on PATH; skipped without simulation",
        )

    cmd = [
        binary,
        "fs",
        "--format",
        "json",
        "--scanners",
        "vuln,misconfig",
        "--quiet",
        str(target_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=180,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            return ScannerOutcome(
                scanner="trivy",
                status="failed",
                message=f"trivy exited with code {proc.returncode}",
            )
        payload = json.loads(proc.stdout or "{}")
        findings: list[NormalizedFinding] = []
        for result in payload.get("Results", []):
            target = str(result.get("Target") or "")
            for vuln in result.get("Vulnerabilities") or []:
                cve = str(vuln.get("VulnerabilityID") or "")
                pkg = str(vuln.get("PkgName") or "package")
                fixed = vuln.get("FixedVersion")
                findings.append(
                    NormalizedFinding(
                        title=f"{cve}: {pkg} ({vuln.get('InstalledVersion', '')})",
                        description=str(vuln.get("Title") or vuln.get("Description") or cve),
                        category=VulnerabilityCategory.DEPENDENCY_CVE,
                        severity=_map_trivy_severity(vuln.get("Severity")),
                        scanner_source="trivy",
                        rule_id=cve or None,
                        cve_id=cve or None,
                        file_path=target or None,
                        line_number=None,
                        code_snippet_redacted=None,
                        remediation_guidance=(
                            f"Upgrade {pkg} to version {fixed}."
                            if fixed
                            else f"Review advisory {cve} for {pkg} mitigation."
                        ),
                        evidence_json={
                            "pkg": pkg,
                            "installed_version": vuln.get("InstalledVersion"),
                            "fixed_version": fixed,
                        },
                    )
                )
            for misconf in result.get("Misconfigurations") or []:
                rule_id = str(misconf.get("ID") or "misconfig")
                findings.append(
                    NormalizedFinding(
                        title=str(misconf.get("Title") or rule_id),
                        description=str(misconf.get("Description") or "IaC misconfiguration"),
                        category=VulnerabilityCategory.IAC_MISCONFIGURATION,
                        severity=_map_trivy_severity(misconf.get("Severity")),
                        scanner_source="trivy",
                        rule_id=rule_id,
                        cve_id=None,
                        file_path=target or None,
                        line_number=None,
                        code_snippet_redacted=None,
                        remediation_guidance=str(
                            misconf.get("Resolution") or "Harden infrastructure configuration."
                        ),
                        evidence_json={"id": rule_id, "type": result.get("Type")},
                    )
                )
        return ScannerOutcome(
            scanner="trivy",
            status="completed",
            message=f"Completed ({len(findings)} findings)",
            findings=findings,
        )
    except Exception as exc:
        logger.error("Trivy execution error", extra={"extra_fields": {"error": str(exc)}})
        return ScannerOutcome(
            scanner="trivy",
            status="failed",
            message=f"trivy execution failed: {exc}",
        )


def execute_repository_scan(
    target_path: Path,
    policy: dict[str, Any],
) -> tuple[dict[str, str], list[NormalizedFinding]]:
    """Run enabled scanners against a local repository path and return honest statuses."""
    statuses: dict[str, str] = {}
    findings: list[NormalizedFinding] = []

    runners = [
        ("enable_gitleaks", "gitleaks", run_gitleaks),
        ("enable_semgrep", "semgrep", run_semgrep),
        ("enable_trivy", "trivy", run_trivy),
    ]
    for flag, key, runner in runners:
        if not policy.get(flag, True):
            statuses[key] = "skipped_by_policy"
            continue
        outcome = runner(target_path)
        statuses[key] = outcome.status
        findings.extend(outcome.findings)

    return statuses, findings
