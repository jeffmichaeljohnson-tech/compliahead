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
from shields.spdx_expression_ast import (
    AMBIGUOUS_NEEDS_COUNSEL,
    RESTRICTED_BLOCKED,
    evaluate_spdx_expression,
    spdx_base_family,
)

# Visual accessibility neutrality constant (§11.2)
inferred_anger_or_yelling: bool = False

DEFAULT_RESTRICTED_LICENSES: tuple[str, ...] = (
    "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "SSPL-1.0", "BUSL-1.1", "Elastic-2.0", "CC-BY-NC-4.0", "CC-BY-NC-3.0",
    "CC-BY-NC-SA-4.0", "CC-BY-NC",
)
_LICENSE_MANIFEST_NAMES: tuple[str, ...] = (
    "license", "copying", "notice", "third_party", "package.json", "pyproject.toml", "cargo.toml",
)
_EXPLICIT_RESTRICTED_TOKEN_RE = re.compile(
    r"\b(?:AGPL-3\.0(?:-only|-or-later|\+)?|GPL-3\.0(?:-only|-or-later|\+)?|SSPL-1\.0|BUSL-1\.1|Elastic-2\.0|CC-BY-NC(?:-SA)?(?:-[34]\.0)?)\b",
    re.IGNORECASE,
)
_UNSAFE_LOADERS = frozenset({
    "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
    "marshal.loads", "marshal.load", "dill.loads", "dill.load",
    "cloudpickle.loads", "cloudpickle.load", "joblib.load",
    "yaml.unsafe_load", "yaml.full_load",
})
_UNSAFE_IMPORT_MODULES = frozenset({"pickle", "cPickle", "marshal", "dill", "cloudpickle", "joblib"})

DEFAULT_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("AWS_KEY", r"AKIA[0-9A-Z]{16}"),
    ("API_KEY_SK", r"sk-[A-Za-z0-9]{20,}"),
    ("GITHUB_TOKEN", r"ghp_[A-Za-z0-9]{30,}"),
    ("PEM_PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)

SHELL_PIPE_EXEC_PATTERN = re.compile(
    r"\b(?:curl|wget)\b[^|\n;]{0,512}\|\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:ba|z)?sh\b",
    re.IGNORECASE,
)


def _restricted_license_finding(clean_id: str) -> SurfaceFinding:
    return SurfaceFinding(
        surface_id="S2",
        severity="HIGH",
        code="RESTRICTED_COPYLEFT_LICENSE",
        message=f"Restricted copyleft/non-permissive license detected: {clean_id}",
        remediation="Obtain commercial license or migrate to a permissive license (e.g. Apache-2.0 or MIT).",
        standards_refs=("ISO-42001-A.6.2.3", "SPDX-3.0.1"),
    )


def _homoglyph_license_finding() -> SurfaceFinding:
    return SurfaceFinding(
        surface_id="S2",
        severity="HIGH",
        code="UNVERIFIED_LICENSE_HOMOGLYPH",
        message="Non-ASCII or homoglyph character detected in license identifier.",
        remediation="Replace with canonical ASCII SPDX license identifier and verify upstream LICENSE text.",
        standards_refs=("ISO-42001-A.6.2.3", "SPDX-3.0.1"),
    )


def _evaluate_license_expr(spdx_id: str, rules: dict[str, Any] | None = None) -> list[SurfaceFinding]:
    if not spdx_id or not isinstance(spdx_id, str):
        return []
    clean_id = spdx_id.strip()
    if not clean_id:
        return []
    cfg = (rules or {}).get("supply_chain_and_code", {})
    restricted_set = {spdx_base_family(str(item)) for item in cfg.get("restricted_licenses", DEFAULT_RESTRICTED_LICENSES)}
    ev = evaluate_spdx_expression(clean_id, commercial=True)
    if ev["state"] == AMBIGUOUS_NEEDS_COUNSEL and ev["reason"] == "UNVERIFIED_LICENSE_HOMOGLYPH":
        return [_homoglyph_license_finding()]
    if ev["state"] == RESTRICTED_BLOCKED:
        return [_restricted_license_finding(clean_id)]
    if "/" in clean_id and "(" not in clean_id:
        parts = [p.strip() for p in clean_id.split("/") if p.strip()]
        if any(spdx_base_family(p) in restricted_set for p in parts):
            return [_restricted_license_finding(clean_id)]
    if any(spdx_base_family(tok) in restricted_set for tok in ev.get("licenses", [])):
        return [_restricted_license_finding(clean_id)]
    return []


def check_spdx_license(
    spdx_id: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify SPDX expression against restricted copyleft list and homoglyph rules (S2)."""
    return _evaluate_license_expr(spdx_id, rules)


def scan_secrets(
    content: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Scan content for hardcoded secrets, private keys, and API tokens (S1)."""
    if not content:
        return []
    cfg = (rules or {}).get("supply_chain_and_code", {})
    configured_patterns = cfg.get("secret_patterns")
    merged: dict[str, str] = dict(DEFAULT_SECRET_PATTERNS)
    if isinstance(configured_patterns, (list, tuple)):
        for idx, item in enumerate(configured_patterns):
            if isinstance(item, (list, tuple)) and len(item) == 2:
                merged[str(item[0])] = str(item[1])
            elif isinstance(item, str):
                merged[f"CUSTOM_SECRET_{idx}"] = item
    elif isinstance(configured_patterns, dict):
        for k, v in configured_patterns.items():
            merged[str(k)] = str(v)

    matched_kinds: list[str] = []
    for name, pat in merged.items():
        try:
            if re.search(pat, content):
                matched_kinds.append(name)
        except re.error:
            continue
    if not matched_kinds:
        return []
    return [
        SurfaceFinding(
            surface_id="S1",
            severity="CRITICAL",
            code="HARDCODED_SECRET_DETECTED",
            message=f"Hardcoded secret detected ({', '.join(matched_kinds)}).",
            remediation="Rotate exposed credential immediately and replace with secret management vault.",
            standards_refs=("OWASP-LLM06", "ISO-42001-A.6.2.6"),
        )
    ]


def _is_safe_loader_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return "safeloader" in node.id.casefold()
    if isinstance(node, ast.Attribute):
        return "safeloader" in node.attr.casefold()
    return False


def _extract_call_args_snippet(content: str, start_idx: int) -> str:
    depth, end = 1, start_idx
    limit = min(len(content), start_idx + 400)
    while end < limit and depth > 0:
        ch = content[end]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        end += 1
    return content[start_idx:end]


def scan_unsafe_deserialization(
    content: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Detect unsafe model or object deserialization (S8)."""
    if not content:
        return []
    detected, detail = False, ""

    try:
        tree = ast.parse(content)
        unsafe_aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in _UNSAFE_IMPORT_MODULES:
                for alias in node.names:
                    if alias.name in ("load", "loads"):
                        unsafe_aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func_str = ""
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                func_str = f"{node.func.value.id}.{node.func.attr}"
            elif isinstance(node.func, ast.Name):
                func_str = unsafe_aliases.get(node.func.id, node.func.id)
            if func_str in _UNSAFE_LOADERS:
                detected, detail = True, f"Call to unsafe deserializer: {func_str}"
                break
            if func_str == "torch.load":
                if not any(kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords):
                    detected, detail = True, "torch.load() invoked without weights_only=True"
                    break
            if func_str == "yaml.load":
                has_safe = (len(node.args) >= 2 and _is_safe_loader_expr(node.args[1])) or any(
                    kw.arg == "Loader" and _is_safe_loader_expr(kw.value) for kw in node.keywords
                )
                if not has_safe:
                    detected, detail = True, "yaml.load() invoked without SafeLoader"
                    break
    except SyntaxError:
        pass

    if not detected:
        if re.search(r"\b(?:pickle|cPickle|marshal|dill|cloudpickle|joblib)\.loads?\s*\(|\byaml\.(?:unsafe_load|full_load)\s*\(", content):
            detected, detail = True, "Unsafe pickle/marshal/yaml deserializer invocation detected"
        if not detected:
            for m in re.finditer(r"\btorch\.load\s*\(", content):
                if not re.search(r"weights_only\s*=\s*True", _extract_call_args_snippet(content, m.end())):
                    detected, detail = True, "torch.load() without weights_only=True detected"
                    break
        if not detected:
            for m in re.finditer(r"\byaml\.load\s*\(", content):
                if "safeloader" not in _extract_call_args_snippet(content, m.end()).casefold():
                    detected, detail = True, "yaml.load() without SafeLoader detected"
                    break

    if not detected:
        return []
    return [
        SurfaceFinding(
            surface_id="S8",
            severity="CRITICAL",
            code="UNSAFE_MODEL_OR_OBJECT_DESERIALIZATION",
            message=f"Unsafe model/object deserialization detected: {detail}",
            remediation="Migrate to SafeTensors/ONNX or pass weights_only=True / SafeLoader explicitly.",
            standards_refs=("OWASP-LLM05", "ONNX-Safe-Runtime", "MITRE-ATLAS"),
        )
    ]


def scan_dynamic_code_exec(
    content: str, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Detect dynamic code execution risks such as pipe-to-shell or eval/exec (S1)."""
    if not content:
        return []
    detected, detail = False, ""
    if m_pipe := SHELL_PIPE_EXEC_PATTERN.search(content):
        detected, detail = True, f"Pipe-to-shell command pattern: '{m_pipe.group(0).strip()}'"
    if not detected:
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                    detected, detail = True, f"Dynamic execution via {node.func.id}()"
                    break
        except SyntaxError:
            if re.search(r"(?<!\.)\b(?:eval|exec)\s*\(", content):
                detected, detail = True, "Dynamic execution keyword detected (eval/exec)"
    if not detected:
        return []
    return [
        SurfaceFinding(
            surface_id="S1",
            severity="HIGH",
            code="DYNAMIC_CODE_EXECUTION_RISK",
            message=f"Dynamic code execution risk detected: {detail}",
            remediation="Refactor to avoid dynamic evaluation or piping untrusted input to shells.",
            standards_refs=("ISO-42001-A.6.2.4", "OWASP-ASI02"),
        )
    ]


def evaluate(ctx: ScanContext, rules: dict[str, Any]) -> list[SurfaceFinding]:
    """Topological evaluation of S1, S2, and S8 supply chain & code surfaces."""
    content = ctx.content_text or ""
    findings: list[SurfaceFinding] = []
    findings.extend(scan_secrets(content, rules))
    findings.extend(scan_dynamic_code_exec(content, rules))
    findings.extend(scan_mcp_and_hook_config_commands(content, ctx.target_path, rules))
    findings.extend(scan_unsafe_deserialization(content, rules))

    seen_licenses: set[str] = set()
    for key in ("spdx_license", "spdx_id", "license", "package_license"):
        lic = ctx.metadata.get(key)
        if isinstance(lic, str) and lic.strip():
            seen_licenses.add(lic.strip())
        elif isinstance(lic, (list, tuple)):
            seen_licenses.update(item.strip() for item in lic if isinstance(item, str) and item.strip())

    deps = ctx.metadata.get("dependencies") or ctx.metadata.get("sbom_packages")
    dep_items = deps.values() if isinstance(deps, dict) else (deps if isinstance(deps, (list, tuple)) else ())
    for dep in dep_items:
        lic = (dep.get("license") or dep.get("spdx_id")) if isinstance(dep, dict) else dep
        if isinstance(lic, str) and lic.strip():
            seen_licenses.add(lic.strip())

    if content:
        parsed_line_nos: set[int] = set()
        for line_no, line in enumerate(content.splitlines(), 1):
            for m in re.finditer(r"SPDX-License-Identifier:\s*([^\r\n#*/;]+)", line, re.IGNORECASE):
                seen_licenses.add(m.group(1).strip().rstrip(".,;"))
                parsed_line_nos.add(line_no)
            for m in re.finditer(r'"license"\s*:\s*"([^"\r\n]+)"', line, re.IGNORECASE):
                seen_licenses.add(m.group(1).strip().rstrip(".,;"))
                parsed_line_nos.add(line_no)
        for m in re.finditer(r"\blicensed\s+under\s+(?:the\s+)?([A-Za-z0-9\.\-]+)", content, re.IGNORECASE):
            seen_licenses.add(m.group(1).strip().rstrip("."))
        target_name = Path(ctx.target_path).name.casefold() if ctx.target_path else ""
        if target_name and target_name != "third_party_notices.md" and any(tok in target_name for tok in _LICENSE_MANIFEST_NAMES):
            for line_no, line in enumerate(content.splitlines(), 1):
                if line_no in parsed_line_nos:
                    continue
                for m in _EXPLICIT_RESTRICTED_TOKEN_RE.finditer(line):
                    seen_licenses.add(m.group(0).strip())

    for lic_id in sorted(seen_licenses):
        findings.extend(_evaluate_license_expr(lic_id, rules))
    return findings
