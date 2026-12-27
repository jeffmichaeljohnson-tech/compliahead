"""Local Studio policy profile and review actions."""
from bootstrap import policy_review
from bootstrap.jurisdiction_rules import COVERED, DEFAULT_FACTS, STATE_NAMES, validate
from bootstrap.policy_monitor import StaleReview
from bootstrap.policy_review import snapshot, update
from bootstrap.creator_connections import catalog


def policy_response(studio, data: dict | None = None):
    try:
        root = studio.workspace_root
        result = snapshot(root) if data is None else update(root, data)
        result["providers"] = [row for row in catalog() if row["id"] != "other"]
        return studio._safe_json(result)
    except StaleReview:
        return studio._safe_json({"error": "Documents or settings changed. Reload status before continuing."}, 409)
    except PermissionError:
        return studio._safe_json({"error": "Check your project folder selection and local file access."}, 403)
    except (ValueError, TypeError, RecursionError):
        if isinstance(data, dict) and data.get("action") == "link":
            return studio._safe_json({"error": "Check the provider, permission and local path. Use a distinct file "
                                      "with at least 20 visible characters, up to 1 MiB. Named notices such as "
                                      "terms.md and privacy.md are already scanned."}, 400)
        return studio._safe_json({"error": "Check the review settings and local records."}, 400 if data is not None else 503)
    except OSError:
        return studio._safe_json({"error": "Local policy review is unavailable. Check project access."}, 503)


_REGION_TRACKS = {
    "us": ["nist_rmf_omb_m25_22"],
    "eu": ["eu_ai_act_pren_18286", "gdpr_iso_27701"],
    "global": ["eu_ai_act_pren_18286", "gdpr_iso_27701", "nist_rmf_omb_m25_22", "imda_agentic_ai"],
}
_SURFACE_PUBLISHING = {"code_agents": ["git_push"], "saas_api": ["git_push", "vercel_netlify"], "media_voice": ["git_push"]}


def questionnaire_scope(regions: list[str], surface: str) -> dict[str, list[str]]:
    """Map Slide 1 regions & surface onto questionnaire regulatory tracks, packs, and publishing surfaces."""
    tracks = ["iso_42001_42005_42006"]
    for reg in regions:
        tracks.extend(t for t in _REGION_TRACKS.get(reg, []) if t not in tracks)
    packs = ["general_software"]
    if surface == "media_voice":
        tracks.append("c2pa_2_1_iscc")
        packs.append("creator_c2pa_shield")
    return {
        "regulatory_tracks": tracks,
        "regional_industry_packs": packs,
        "publishing_surfaces": list(_SURFACE_PUBLISHING.get(surface, ["git_push"])),
    }


def market_options(ws):
    # Read settings only. Opening Setup must never initiate a scan.
    prior = policy_review._stored(ws) or {}
    states = prior.get("states", [])
    if not states:
        from apps.command_center.autopilot_detail_routes import load_onboarding_draft
        draft_states = load_onboarding_draft(ws).get("state_markets")
        if isinstance(draft_states, list):
            states = [s for s in draft_states if isinstance(s, str) and s in COVERED]
    return {"states": states, "revision": prior.get("revision"),
            "options": {code: STATE_NAMES[code] for code in sorted(COVERED)}}


def market_change(ws, payload, regions):
    change = payload.get("state_markets")
    if "state_markets" not in payload:
        return None
    if not isinstance(change, dict) or set(change) != {"states", "revision"}:
        raise ValueError("Invalid markets")
    prior = policy_review._stored(ws) or {}
    if change["revision"] != prior.get("revision"):
        raise policy_review.StaleReview("Settings changed")
    states, facts = validate(change["states"], prior.get("facts", DEFAULT_FACTS))
    if states and not {"us", "global"}.intersection(regions):
        raise ValueError("Select US or global")
    return {"action": "save", "revision": change["revision"], "states": states, "facts": facts}
