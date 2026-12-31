"""
Nomos-42 Lane 2A Domain Engine 1: Supply Chain, AST & Serialization Safety.

Covers Surfaces:
- S1: Code & AST Safety (Hardcoded Secrets & Dynamic Code Execution Risk)
- S2: Dependency & SPDX 3.0.1 License / SBOM Gate
- S8: Model & Artifact Serialization / Deserialization Safety

Treats ALL CAPS strictly neutrally (inferred_anger_or_yelling = False).
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Any

from engine import ScanContext, SurfaceFinding
from engine.agent_config_scanner import scan_mcp_and_hook_config_commands

# Visual accessibility neutrality constant (§11.2)
inferred_anger_or_yelling: bool = False

DEFAULT_RESTRICTED_LICENSES: tuple[str, ...] = (
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
    "CC-BY-NC-4.0",
    "CC-BY-NC-3.0",
    "CC-BY-NC-SA-4.0",
    "CC-BY-NC",
)

_LICENSE_MANIFEST_NAMES: tuple[str, ...] = (
    "license", "copying", "notice", "third_party", "package.json", "pyproject.toml", "cargo.toml",
)
_EXPLICIT_RESTRICTED_TOKEN_RE = re.compile(
    r"\b(?:AGPL-3\.0(?:-only|-or-later)?|GPL-3\.0(?:-only|-or-later)?|SSPL-1\.0|CC-BY-NC(?:-SA)?(?:-[34]\.0)?)\b",
    re.IGNORECASE,
)

DEFAULT_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("AWS_KEY", r"AKIA[0-9A-Z]{16}"),
    ("API_KEY_SK", r"sk-[A-Za-z0-9]{20,}"),
    ("GITHUB_TOKEN", r"ghp_[A-Za-z0-9]{30,}"),
    ("PEM_PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)

SHELL_PIPE_EXEC_PATTERN = re.compile(
    r"\b(?:curl|wget)\b[^|\n;]*\|\s*(?:ba|z)?sh\b",
    re.IGNORECASE,
)


def check_spdx_license(
    spdx_id: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify license against restricted copyleft list (S2)."""
    findings: list[SurfaceFinding] = []
    if not spdx_id or not isinstance(spdx_id, str):
        return findings

    cfg = (rules or {}).get("supply_chain_and_code", {})
    restricted_list = cfg.get("restricted_licenses", DEFAULT_RESTRICTED_LICENSES)
    def _spdx_family(val: str) -> str:
        return re.sub(r"(?:-(?:only|or-later)|\+)$", "", val.strip().casefold())

    restricted_set = {_spdx_family(str(item)) for item in restricted_list}
    clean_id = spdx_id.strip()
    if _spdx_family(clean_id) in restricted_set:
        findings.append(
            SurfaceFinding(
                surface_id="S2",
                severity="HIGH",
                code="RESTRICTED_COPYLEFT_LICENSE",
                message=f"Restricted copyleft/non-permissive license detected: {clean_id}",
                remediation="Obtain commercial license or migrate to a permissive license (e.g. Apache-2.0 or MIT).",
                standards_refs=("ISO-42001-A.6.2.3", "SPDX-3.0.1"),
            )
        )

    return findings


def scan_secrets(
    content: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Scan content for hardcoded secrets, private keys, and API tokens (S1)."""
    findings: list[SurfaceFinding] = []
    if not content:
        return findings

    cfg = (rules or {}).get("supply_chain_and_code", {})
    configured_patterns = cfg.get("secret_patterns")

    patterns: list[tuple[str, str]]
    if isinstance(configured_patterns, (list, tuple)):
        patterns = []
        for item in configured_patterns:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                patterns.append((str(item[0]), str(item[1])))
            elif isinstance(item, str):
                patterns.append(("CUSTOM_SECRET", item))
    elif isinstance(configured_patterns, dict):
        patterns = [(k, str(v)) for k, v in configured_patterns.items()]
    else:
        patterns = list(DEFAULT_SECRET_PATTERNS)

    matched_kinds: list[str] = []
    for name, pat in patterns:
        try:
            if re.search(pat, content):
                matched_kinds.append(name)
        except re.error:
            continue

    if matched_kinds:
        findings.append(
            SurfaceFinding(
                surface_id="S1",
                severity="CRITICAL",
                code="HARDCODED_SECRET_DETECTED",
                message=f"Hardcoded secret detected ({', '.join(matched_kinds)}).",
                remediation="Rotate exposed credential immediately and replace with secret management vault.",
                standards_refs=("OWASP-LLM06", "ISO-42001-A.6.2.6"),
            )
        )

    return findings


def scan_unsafe_deserialization(
    content: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Detect unsafe model or object deserialization (S8)."""
    findings: list[SurfaceFinding] = []
    if not content:
        return findings

    detected = False
    detail = ""

    # 1. AST-based structural inspection for Python snippets
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            func_str = ""
            if isinstance(node.func, ast.Attribute):
                val = node.func.value
                val_id = val.id if isinstance(val, ast.Name) else ""
                func_str = f"{val_id}.{node.func.attr}" if val_id else node.func.attr
            elif isinstance(node.func, ast.Name):
                func_str = node.func.id

            if func_str in ("pickle.loads", "cPickle.loads", "marshal.loads"):
                detected = True
                detail = f"Call to unsafe deserializer: {func_str}"
                break

            if func_str == "torch.load":
                has_weights_only = any(
                    kw.arg == "weights_only"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                if not has_weights_only:
                    detected = True
                    detail = "torch.load() invoked without weights_only=True"
                    break

            if func_str == "yaml.load":
                has_safe_loader = False
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        if isinstance(kw.value, ast.Name) and "safeloader" in kw.value.id.lower():
                            has_safe_loader = True
                        elif isinstance(kw.value, ast.Attribute) and "safeloader" in kw.value.attr.lower():
                            has_safe_loader = True
                if not has_safe_loader:
                    detected = True
                    detail = "yaml.load() invoked without SafeLoader"
                    break
    except Exception:
        pass

    # 2. Text / Regex fallback if AST did not flag
    if not detected:
        if re.search(r"\b(?:pickle|cPickle|marshal)\.loads\s*\(", content):
            detected = True
            detail = "Unsafe pickle/marshal deserializer invocation detected"
        elif re.search(r"\btorch\.load\s*\(", content):
            if not re.search(r"\btorch\.load\s*\([^)]*weights_only\s*=\s*True", content):
                detected = True
                detail = "torch.load() without weights_only=True detected"
        elif re.search(r"\byaml\.load\s*\(", content):
            if not re.search(r"\byaml\.load\s*\([^)]*SafeLoader", content, re.IGNORECASE):
                detected = True
                detail = "yaml.load() without SafeLoader detected"

    if detected:
        findings.append(
            SurfaceFinding(
                surface_id="S8",
                severity="CRITICAL",
                code="UNSAFE_MODEL_OR_OBJECT_DESERIALIZATION",
                message=f"Unsafe model/object deserialization detected: {detail}",
                remediation="Migrate to SafeTensors/ONNX or pass weights_only=True / SafeLoader explicitly.",
                standards_refs=("OWASP-LLM05", "ONNX-Safe-Runtime", "MITRE-ATLAS"),
            )
        )

    return findings


def scan_dynamic_code_exec(
    content: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Detect dynamic code execution risks such as pipe-to-shell or eval/exec (S1)."""
    findings: list[SurfaceFinding] = []
    if not content:
        return findings

    detected = False
    detail = ""

    # Shell pipe to shell interpreter
    m_pipe = SHELL_PIPE_EXEC_PATTERN.search(content)
    if m_pipe:
        detected = True
        detail = f"Pipe-to-shell command pattern: '{m_pipe.group(0).strip()}'"

    # AST check for eval() or exec()
    if not detected:
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                        detected = True
                        detail = f"Dynamic execution via {node.func.id}()"
                        break
        except Exception:
            pass

    # Regex fallback for eval() or exec()
    if not detected:
        if re.search(r"\b(?:eval|exec)\s*\(", content):
            detected = True
            detail = "Dynamic execution keyword detected (eval/exec)"

    if detected:
        findings.append(
            SurfaceFinding(
                surface_id="S1",
                severity="HIGH",
                code="DYNAMIC_CODE_EXECUTION_RISK",
                message=f"Dynamic code execution risk detected: {detail}",
                remediation="Refactor to avoid dynamic evaluation or piping untrusted input to shells.",
                standards_refs=("ISO-42001-A.6.2.4", "OWASP-ASI02"),
            )
        )

    return findings


def evaluate(ctx: ScanContext, rules: dict[str, Any]) -> list[SurfaceFinding]:
    """Topological evaluation of S1, S2, and S8 supply chain & code surfaces."""
    findings: list[SurfaceFinding] = []
    content = ctx.content_text or ""

    # S1: Hardcoded Secrets
    findings.extend(scan_secrets(content, rules))

    # S1: Dynamic Code Execution Risk
    findings.extend(scan_dynamic_code_exec(content, rules))

    # S1: MCP / hook command vectors (RF-CFG-05, RF-CFG-15)
    findings.extend(scan_mcp_and_hook_config_commands(content, ctx.target_path, rules))

    # S8: Unsafe Deserialization
    findings.extend(scan_unsafe_deserialization(content, rules))

    # S2: SPDX License verification from metadata and content
    seen_licenses: set[str] = set()

    for key in ("spdx_license", "spdx_id", "license", "package_license"):
        lic = ctx.metadata.get(key)
        if isinstance(lic, str) and lic.strip():
            seen_licenses.add(lic.strip())
        elif isinstance(lic, (list, tuple)):
            for item in lic:
                if isinstance(item, str) and item.strip():
                    seen_licenses.add(item.strip())

    deps = ctx.metadata.get("dependencies") or ctx.metadata.get("sbom_packages")
    if isinstance(deps, (list, tuple)):
        for dep in deps:
            if isinstance(dep, dict):
                lic = dep.get("license") or dep.get("spdx_id")
                if isinstance(lic, str) and lic.strip():
                    seen_licenses.add(lic.strip())
            elif isinstance(dep, str) and dep.strip():
                seen_licenses.add(dep.strip())
    elif isinstance(deps, dict):
        for dep_info in deps.values():
            if isinstance(dep_info, dict):
                lic = dep_info.get("license") or dep_info.get("spdx_id")
                if isinstance(lic, str) and lic.strip():
                    seen_licenses.add(lic.strip())
            elif isinstance(dep_info, str) and dep_info.strip():
                seen_licenses.add(dep_info.strip())

    if content:
        from shields.spdx_expression_ast import RESTRICTED_BLOCKED, evaluate_spdx_expression
        def _record_ast_expr(expr_raw: str) -> None:
            ev = evaluate_spdx_expression(expr_raw, commercial=True)
            if ev["state"] == RESTRICTED_BLOCKED:
                findings.append(SurfaceFinding(
                    surface_id="S2", severity="HIGH", code="RESTRICTED_COPYLEFT_LICENSE",
                    message=f"Restricted copyleft/non-permissive license detected: {expr_raw}",
                    remediation="Obtain commercial license or migrate to a permissive license (e.g. Apache-2.0 or MIT).",
                    standards_refs=("ISO-42001-A.6.2.3", "SPDX-3.0.1"),
                ))
            elif ev["state"] == "AMBIGUOUS_NEEDS_COUNSEL" and ev["reason"] == "UNVERIFIED_LICENSE_HOMOGLYPH":
                findings.append(SurfaceFinding(
                    surface_id="S2", severity="HIGH", code="UNVERIFIED_LICENSE_HOMOGLYPH",
                    message="Non-ASCII or homoglyph character detected in license identifier.",
                    remediation="Replace with canonical ASCII SPDX license identifier and verify upstream LICENSE text.",
                    standards_refs=("ISO-42001-A.6.2.3", "SPDX-3.0.1"),
                ))
        for m in re.finditer(r"SPDX-License-Identifier:\s*([^\r\n#*/;]+)", content, re.IGNORECASE):
            _record_ast_expr(m.group(1).strip().rstrip(".,;"))
        for m in re.finditer(r'"license"\s*:\s*"([^"\r\n]+)"', content, re.IGNORECASE):
            _record_ast_expr(m.group(1).strip().rstrip(".,;"))
        for m in re.finditer(r"\blicensed\s+under\s+(?:the\s+)?([A-Za-z0-9\.\-]+)", content, re.IGNORECASE):
            seen_licenses.add(m.group(1).strip().rstrip("."))
        target_name = Path(ctx.target_path).name.casefold() if ctx.target_path else ""
        if target_name and any(tok in target_name for tok in _LICENSE_MANIFEST_NAMES):
            for m in _EXPLICIT_RESTRICTED_TOKEN_RE.finditer(content):
                seen_licenses.add(m.group(0).strip())

    for lic_id in sorted(seen_licenses):
        findings.extend(check_spdx_license(lic_id, rules))

    return findings
