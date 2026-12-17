"""
Nomos-42 Phase 6 Pillar 4: WCAG 2.2 AA HTML Auditor & Prompt-to-Alt Auto-Fixer (F45).

Audits HTML for accessibility violations and injects Prompt-to-Alt descriptions using stdlib html.parser.
"""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False

PROMPT_FLAG_STRIP_RE = re.compile(r"\s+--[a-zA-Z][\w\-]*(?:\s+[^\s\-]+)?")
CSS_DIM_RE = re.compile(r"(?<![-\w])(width|height)\s*:\s*(\d+(?:\.\d+)?)px\b", re.IGNORECASE)
INTERACTIVE_TAG_RE = re.compile(
    r"<(?:(?:button|a|input)\b[^>]*|[a-zA-Z][a-zA-Z0-9:-]*\b[^>]*\brole=[\"']button[\"'][^>]*)>",
    re.IGNORECASE,
)
STYLE_ATTR_RE = re.compile(r'(\bstyle\s*=\s*)(["\'])(.*?)\2', re.IGNORECASE | re.DOTALL)
UNDERSIZED_PROP_RE = re.compile(
    r"((?<![-\w])(?:width|height)\s*:\s*)(?:[01]?\d|2[0-3])(?:\.\d+)?px\b",
    re.IGNORECASE,
)


class _WCAGInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.has_html_tag = False
        self.has_html_lang = False
        self.label_fors: set[str] = set()
        self.inputs: list[dict[str, str]] = []
        self.imgs: list[dict[str, str]] = []
        self.undersized_targets: list[str] = []
        self.unlabeled_buttons = 0
        self._in_button = False
        self._btn_has_aria = False
        self._btn_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "html":
            self.has_html_tag = True
            self.has_html_lang = bool(ad.get("lang", "").strip())
        elif t == "label" and ad.get("for"):
            self.label_fors.add(ad["for"])
        elif t == "img":
            self.imgs.append(ad)
        elif t == "input" and ad.get("type", "text").lower() not in ("hidden", "submit", "reset", "button"):
            self.inputs.append(ad)
        elif t == "button":
            self._in_button = True
            self._btn_has_aria = bool(ad.get("aria-label", "").strip() or ad.get("aria-labelledby", "").strip() or ad.get("title", "").strip())
            self._btn_text = []

        if t in ("button", "a", "input") or ad.get("role") == "button":
            style = ad.get("style", "")
            for dim_name, px_str in CSS_DIM_RE.findall(style):
                if float(px_str) < 24.0:
                    self.undersized_targets.append(f"{t}:{dim_name}={px_str}px")

    def handle_data(self, data: str) -> None:
        if self._in_button:
            self._btn_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "button" and self._in_button:
            if not self._btn_has_aria and not "".join(self._btn_text).strip():
                self.unlabeled_buttons += 1
            self._in_button = False


def _synthesize_alt_from_prompt(src: str, registry: dict[str, str]) -> str:
    raw = registry.get(src) or registry.get(Path(src).name) or ""
    cleaned = PROMPT_FLAG_STRIP_RE.sub("", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ,.;:-")
    if not cleaned:
        stem = Path(src).stem.replace("_", " ").replace("-", " ").strip() or "illustration"
        cleaned = f"Graphic showing {stem}"
    return cleaned[:122] + "..." if len(cleaned) > 125 else cleaned


def audit_and_autofix_wcag_html(html_text: str, prompt_registry: dict[str, str] | None = None) -> dict[str, Any]:
    """Audit HTML for WCAG 2.2 AA violations and inject Prompt-to-Alt descriptions (F45)."""
    reg = prompt_registry or {}
    inspector = _WCAGInspector()
    inspector.feed(html_text)
    violations: list[dict[str, str]] = []
    fixed = html_text
    synthesized_alts: dict[str, str] = {}

    if inspector.has_html_tag and not inspector.has_html_lang:
        violations.append({"code": "WCAG_3_1_1_MISSING_HTML_LANG", "detail": "<html> missing lang attribute."})
        fixed = re.sub(r"<html(?=\s|>)", '<html lang="en"', fixed, count=1, flags=re.IGNORECASE)

    if inspector.unlabeled_buttons > 0:
        violations.append({"code": "WCAG_4_1_2_UNLABELED_BUTTON", "detail": f"{inspector.unlabeled_buttons} unlabeled <button> element(s)."})

        def _fix_btn(match: re.Match[str]) -> str:
            attrs_part, inner_html = match.group(1), match.group(2)
            inner_text = re.sub(r"<[^>]+>", "", inner_html).strip()
            if inner_text:
                return match.group(0)
            return f'<button aria-label="Action button"{attrs_part}>{inner_html}</button>'

        fixed = re.sub(
            r"<button(?![^>]*\baria-label=)(?![^>]*\baria-labelledby=)(?![^>]*\btitle=)([^>]*)>([\s\S]*?)</button>",
            _fix_btn,
            fixed,
            flags=re.IGNORECASE,
        )

    unlabeled_inputs_found = False
    for inp in inspector.inputs:
        has_lbl = bool(inp.get("aria-label", "").strip() or inp.get("aria-labelledby", "").strip() or (inp.get("id") and inp["id"] in inspector.label_fors))
        if not has_lbl:
            unlabeled_inputs_found = True
            violations.append({"code": "WCAG_1_3_1_UNLABELED_INPUT", "detail": f"Unlabeled <input name='{inp.get('name', '')}'>."})
    if unlabeled_inputs_found:
        fixed = re.sub(
            r"<input(?![^>]*\baria-label=)(?![^>]*\baria-labelledby=)(?![^>]*\btype=[\"'](?:hidden|submit|reset|button)[\"'])([^>]*?)>",
            r'<input aria-label="Form input"\1>',
            fixed,
            flags=re.IGNORECASE,
        )

    if inspector.undersized_targets:
        violations.append({"code": "WCAG_2_5_8_TARGET_SIZE_BELOW_24PX", "detail": ", ".join(inspector.undersized_targets)})

        def _patch_interactive_tag(tag_match: re.Match[str]) -> str:
            return STYLE_ATTR_RE.sub(
                lambda sm, _r=r"\g<1>24px": f"{sm.group(1)}{sm.group(2)}{UNDERSIZED_PROP_RE.sub(_r, sm.group(3))}{sm.group(2)}",
                tag_match.group(0),
            )

        fixed = INTERACTIVE_TAG_RE.sub(_patch_interactive_tag, fixed)

    for img in inspector.imgs:
        if "alt" not in img or not img.get("alt", "").strip():
            src = img.get("src", "")
            alt_text = _synthesize_alt_from_prompt(src, reg)
            synthesized_alts[src or "<src-less>"] = alt_text
            violations.append({"code": "WCAG_1_1_1_MISSING_IMG_ALT", "detail": f"Missing alt on <img src='{src}'>."})
            esc_alt = html.escape(alt_text, quote=True)
            if src:
                esc_src = re.escape(src)
                target_re = rf'(<img\b(?![^>]*\balt=["\'][^"\'\s][^"\']*["\'])[^>]*?\bsrc=["\']{esc_src}["\'][^>]*?)(?<!/)(\s*/?>)'
            else:
                target_re = r'(<img\b(?![^>]*\bsrc=)(?![^>]*\balt=["\'][^"\'\s][^"\']*["\'])[^>]*?)(?<!/)(\s*/?>)'
            fixed = re.sub(
                target_re,
                lambda m, a=esc_alt: (
                    re.sub(r'\balt=["\']\s*["\']', f'alt="{a}"', m.group(0))
                    if re.search(r'\balt=', m.group(1), re.IGNORECASE)
                    else f'{m.group(1)} alt="{a}"{m.group(2)}'
                ),
                fixed,
                count=1,
                flags=re.IGNORECASE,
            )

    recheck = _WCAGInspector()
    recheck.feed(fixed)
    after_ok = (
        (not recheck.has_html_tag or recheck.has_html_lang)
        and recheck.unlabeled_buttons == 0
        and not recheck.undersized_targets
        and all(bool(i.get("alt", "").strip()) for i in recheck.imgs)
        and all(
            bool(inp.get("aria-label", "").strip() or inp.get("aria-labelledby", "").strip() or (inp.get("id") and inp["id"] in recheck.label_fors))
            for inp in recheck.inputs
        )
    )
    return {
        "compliant_before": len(violations) == 0,
        "compliant_after": after_ok,
        "violations": violations,
        "synthesized_alts": synthesized_alts,
        "fixed_html": fixed,
    }
