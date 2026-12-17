"""
Shield Lab (`apps/command_center/shield_lab.py`).

Interactive test harness behind Advanced Studio Tab 3. The registry covers every callable in `shields.__all__`
(a test enforces this). A result reports that the shield ran and what it returned; it does not state that a
project is protected. Only shields with `editable=True` accept browser arguments: they compute over supplied values
and touch no filesystem. Path-taking shields run on a server-owned temporary fixture directory.
"""

from __future__ import annotations

import inspect
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import shields

inferred_anger_or_yelling: bool = False

_GRID = [[float((x * y) % 7) for x in range(8)] for y in range(8)]
_ENTROPY_SAMPLE = "qZ7vK2mP9xT4bN8wR3sL6dF1"
_FIXTURE_HTML = '<img src="logo.png"><button></button>'
_FIXTURE_FILES = {"package.json": '{"name": "sample-app"}', "PRIVACY.md": "# Privacy\nWe process account names.\n"}
_CLIP = '<clip src="stock_clip_01.mp4"/>'
_LICENSES = {"stock_clip_01.mp4": {"license_expired": True, "replacement": "stock_clip_02.mp4"}}


def _fixture_dir(tmp: Path) -> Path:
    (tmp / "sample.txt").write_text("sample media placeholder\n", encoding="utf-8")
    (tmp / "package.json").write_text(_FIXTURE_FILES["package.json"], encoding="utf-8")
    return tmp


@dataclass(frozen=True)
class ShieldEntry:
    name: str
    sample: dict[str, Any]
    editable: bool = True
    call: Callable[[Path], Any] | None = None
    not_runnable_reason: str = ""


def _e(name: str, **sample: Any) -> ShieldEntry:
    return ShieldEntry(name=name, sample=sample)


def _path_entry(name: str, call: Callable[[Path], Any]) -> ShieldEntry:
    return ShieldEntry(name=name, sample={}, editable=False, call=call)


def _no_run(name: str, reason: str) -> ShieldEntry:
    return ShieldEntry(name=name, sample={}, editable=False, not_runnable_reason=reason)


_ENTRIES: tuple[ShieldEntry, ...] = (
    _path_entry("AndroidAICoreGeminiNanoBridge", lambda _t: shields.AndroidAICoreGeminiNanoBridge.validate_aicore_config(shields.AndroidAICoreGeminiNanoBridge.build_aicore_spec())),
    _path_entry("AppleFoundationModelsMLXBridge", lambda _t: shields.AppleFoundationModelsMLXBridge.probe_capabilities()),
    _path_entry("LocalSemanticPrivacyFirewall", lambda _t: shields.LocalSemanticPrivacyFirewall().inspect_and_scrub("Ask the sample user about the invoice")),
    _path_entry("PrivacyFirewallFilter", lambda _t: shields.PrivacyFirewallFilter("lab-salt").filter_event({"event": "open", "path": "sample.txt"})),
    _path_entry("ShadowDaemon", lambda t: shields.ShadowDaemon([_fixture_dir(t)]).scan_once()),
    _no_run("ShieldSuiteContract", "Result dataclass; produced by run_solopreneur_shields_typed."),
    _no_run("TrademarkClearanceContract", "Result dataclass; produced by evaluate_brand_trademark_clearance_typed."),
    _e("american_soundex", word="Compliance"),
    _e("audit_and_autofix_wcag_html", html_text=_FIXTURE_HTML),
    _e("certify_usco_human_authorship", edit_log=[{"actor": "human", "action": "cut", "seconds": 120}], work_title="Sample Work"),
    _e("classify_and_redact_semantic_privacy", text="Ask the sample user about the invoice"),
    _no_run("cli_check_legal_sync", "CLI wrapper writing to stdout; run verify_legal_policy_sync."),
    _no_run("cli_check_trademark", "CLI wrapper writing to stdout; run evaluate_brand_trademark_clearance."),
    _no_run("cli_run_shields", "CLI wrapper writing to stdout; run run_solopreneur_shields."),
    _no_run("cli_scan_once", "CLI wrapper writing to stdout; run scan_once."),
    _e("compute_dct_phash64", grid8=_GRID),
    _e("compute_mirror_invariant_iscc", media_input=_GRID),
    _e("compute_shannon_entropy", token=_ENTROPY_SAMPLE),
    _e("correlate_shadow_planes", plane_events={"browser": [{"event": "visit", "domain": "example.com"}]}),
    _e("damerau_levenshtein_distance", s1="Claude", s2="Clawde"),
    _e("detect_confusable_homoglyphs", label="аpple"),
    _e("evaluate_brand_trademark_clearance", workspace_files=_FIXTURE_FILES),
    _e("evaluate_brand_trademark_clearance_typed", workspace_files=_FIXTURE_FILES),
    _e("evaluate_smb_industry_pack", pack_id="colorado_sb24_205", context={"fte_count": 12, "fine_tuned": True}),
    _e("extract_brand_surfaces", workspace_files=_FIXTURE_FILES),
    _e("extract_codebase_data_practices", workspace_files=_FIXTURE_FILES),
    _path_entry("generate_macos_launchd_plist", lambda t: shields.generate_macos_launchd_plist(workspace_root=str(t))),
    _e("hotswap_nle_timeline_assets", timeline_content=_CLIP, license_registry=_LICENSES),
    _e("ipa_phonetic_feature_distance", word_a="Claude", word_b="Clod"),
    _e("is_high_entropy_secret", token=_ENTROPY_SAMPLE),
    _e("jaro_winkler_similarity", s1="Gemini", s2="Jemini"),
    _e("luhn_valid_16", raw="1234567890123456"),
    _path_entry("match_mirror_invariant_iscc", lambda _t: shields.match_mirror_invariant_iscc(shields.compute_mirror_invariant_iscc(_GRID), shields.compute_mirror_invariant_iscc(_GRID))),
    _e("metaphone_code", word="Compliance"),
    _e("rehydrate_local_response", text="Reply to [NAME_1]", local_rehydration_vault={"[NAME_1]": "sample user"}),
    _e("run_agency_shield", agent_spec={"name": "sample-agent", "tools": ["send_email"], "human_approval": False}),
    _e("run_flow_shield", workflow={"steps": [{"action": "delete_rows"}]}),
    _e("run_growth_shield", campaign={"channel": "email", "consent_recorded": False}),
    _e("run_solopreneur_shields", payload={"vibe": {"sql_schema": "CREATE TABLE notes (id int);"}, "growth": {"channel": "email"}}),
    _e("run_solopreneur_shields_typed", payload={"vibe": {"sql_schema": "CREATE TABLE notes (id int);"}, "growth": {"channel": "email"}}),
    _e("run_swarm_shield", telemetry={"agent_count": 3, "loop_depth": 2}),
    _e("run_vibe_shield", sql_schema="CREATE TABLE notes (id int);", client_code="const key = process.env.API_KEY"),
    _e("run_voice_shield", config={"voice_clone": True, "consent_on_file": False}),
    _path_entry("sample_sparse_video_iframes", lambda t: shields.sample_sparse_video_iframes(_fixture_dir(t) / "sample.txt")),
    _path_entry("scan_once", lambda t: shields.scan_once([_fixture_dir(t)])),
    _e("scan_remotion_and_comfy_workflow", remotion_source="<Video src='clip.mp4'/>", commercial_render=True),
    _e("scrub_pii_string", value="no personal data in this sample"),
    _e("uspto_mra_codex", word="Compliance"),
    _e("uspto_mra_compare", a="Claude", b="Clawd"),
    _e("verify_cfo_anti_deepfake_wire_guard", wire_request={"amount_usd": 50000, "callback_verified": False}),
    _e("verify_legal_policy_sync", workspace_files=_FIXTURE_FILES, policy_docs={"PRIVACY.md": _FIXTURE_FILES["PRIVACY.md"]}),
    _e("verify_subscription_time_travel", asset_event={"vendor": "sample-vendor", "created_at": "2026-01-15T00:00:00Z"}, invoices=[{"vendor": "sample-vendor", "paid": True, "commercial_rights": True, "period_start": "2026-02-01T00:00:00Z", "period_end": "2026-02-28T00:00:00Z"}]),
    _e("word_to_ipa_phones", word="Claude"),
)
SHIELD_REGISTRY: dict[str, ShieldEntry] = {e.name: e for e in _ENTRIES}


def exported_shield_callables() -> list[str]:
    """Names in `shields.__all__` that are callable, excluding compiled regex and tuple constants."""
    return [n for n in shields.__all__ if callable(getattr(shields, n)) and not hasattr(getattr(shields, n), "pattern")]


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=lambda o: o.to_dict() if hasattr(o, "to_dict") else repr(o), sort_keys=True))


def list_shields() -> dict[str, Any]:
    items = [
        {
            "name": e.name,
            "doc": (inspect.getdoc(getattr(shields, e.name)) or "").split("\n", 1)[0][:200],
            "runnable": not e.not_runnable_reason,
            "not_runnable_reason": e.not_runnable_reason,
            "editable": e.editable,
            "sample_args": e.sample,
        }
        for e in _ENTRIES
    ]
    return {
        "count": len(items),
        "runnable_count": sum(1 for i in items if i["runnable"]),
        "shields": items,
        "result_scope": "Output of one call on the shown input; not a statement that a project is protected.",
    }


def run_shield(name: str, args: Any = None) -> tuple[int, dict[str, Any]]:
    """Run one registered shield on its sample, or on caller values for pure shields."""
    entry = SHIELD_REGISTRY.get(name)
    if entry is None:
        return 404, {"error": "UNKNOWN_SHIELD"}
    if entry.not_runnable_reason:
        return 409, {"error": "SHIELD_NOT_DIRECTLY_RUNNABLE", "reason": entry.not_runnable_reason}
    if args is not None and not isinstance(args, dict):
        return 400, {"error": "ARGS_OBJECT_REQUIRED"}
    if args and not entry.editable:
        return 400, {"error": "SHIELD_DOES_NOT_ACCEPT_ARGS"}
    for key, value in (args or {}).items():
        if key not in entry.sample:
            return 400, {"error": "UNKNOWN_ARGUMENT"}
        if type(value) is not type(entry.sample[key]):
            return 400, {"error": f"ARGUMENT_TYPE_MISMATCH:{key}"}
    kwargs = {**entry.sample, **(args or {})}
    with tempfile.TemporaryDirectory() as tmp:
        try:
            result = entry.call(Path(tmp).resolve()) if entry.call else getattr(shields, name)(**kwargs)
        except Exception as exc:  # noqa: BLE001 - reported to the operator as the outcome of this test run
            return 200, {"ok": False, "shield": name, "input": _json_safe(kwargs), "error_type": type(exc).__name__, "error": str(exc)[:400]}
        return 200, {"ok": True, "shield": name, "input": _json_safe(kwargs), "result": _json_safe(result)}


__all__ = ["SHIELD_REGISTRY", "exported_shield_callables", "list_shields", "run_shield"]
