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
CSS_COLOR_TOKEN_RE = re.compile(
    r"#[0-9a-fA-F]{6}(?![0-9a-fA-F])|#[0-9a-fA-F]{3}(?![0-9a-fA-F])|rgba?\(\s*[\d.\s,]+\)|\b(?:white|black)\b",
    re.IGNORECASE,
)
_ATTR_KV_RE = re.compile(r'([a-zA-Z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+)))?')
INTERACTIVE_TAG_RE = re.compile(
    r"<(?:(?:button|a|input)\b[^>]*|[a-zA-Z][a-zA-Z0-9:-]*\b[^>]*\brole=[\"']button[\"'][^>]*)>",
    re.IGNORECASE,
)
STYLE_ATTR_RE = re.compile(r'(\bstyle\s*=\s*)(["\'])(.*?)\2', re.IGNORECASE | re.DOTALL)
UNDERSIZED_PROP_RE = re.compile(
    r"((?<![-\w])(?:width|height)\s*:\s*)(?:[01]?\d|2[0-3])(?:\.\d+)?px\b",
    re.IGNORECASE,
)


def _parse_rgb_color(val: str) -> tuple[int, int, int] | None:
    s = val.strip().lower()
    if s == "white":
        return 255, 255, 255
    if s == "black":
        return 0, 0, 0
    if re.fullmatch(r"#[0-9a-f]{3}", s):
        return int(s[1] * 2, 16), int(s[2] * 2, 16), int(s[3] * 2, 16)
    if re.fullmatch(r"#[0-9a-f]{6}", s):
        return int(s[1:3], 16), int(s[3:5], 16), int(s[5:7], 16)
    m = re.fullmatch(r"rgb\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", s)
    if m:
        r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if all(0 <= c <= 255 for c in (r, g, b)):
            return r, g, b
    ma = re.fullmatch(r"rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(0?\.\d+|1(?:\.0+)?|0)\s*\)", s)
    if ma:
        r, g, b, alpha = int(ma.group(1)), int(ma.group(2)), int(ma.group(3)), float(ma.group(4))
        if all(0 <= c <= 255 for c in (r, g, b)) and 0.0 < alpha <= 1.0:
            return r, g, b
    return None


def _rel_luminance(rgb: tuple[int, int, int]) -> float:
    def _lin(c: int) -> float:
        x = c / 255.0
        return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4
    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1, l2 = _rel_luminance(fg), _rel_luminance(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def _extract_inline_colors(style: str) -> tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]:
    fg = bg = None
    for decl in style.split(";"):
        if ":" not in decl:
            continue
        prop, raw_val = decl.split(":", 1)
        p = prop.strip().lower()
        if p not in ("color", "background-color", "background"):
            continue
        tok_match = CSS_COLOR_TOKEN_RE.search(raw_val)
        if not tok_match:
            continue
        rgb = _parse_rgb_color(tok_match.group(0))
        if rgb is None:
            continue
        if p == "color":
            fg = rgb
        else:
            bg = rgb
    return fg, bg


def _inject_missing_aria_label(tag_html: str, tag_name: str, label_val: str, label_fors: set[str]) -> str:
    inner = tag_html[len(tag_name) + 1 : -1].rstrip("/")
    attrs = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))) for m in _ATTR_KV_RE.finditer(inner)}
    if tag_name == "input" and attrs.get("type", "text").strip().lower() in ("hidden", "submit", "reset", "button"):
        return tag_html
    if attrs.get("aria-label", "").strip() or attrs.get("aria-labelledby", "").strip():
        return tag_html
    if attrs.get("id", "") and attrs["id"] in label_fors:
        return tag_html
    if re.search(r'\baria-label\s*=\s*(?:""|\'\')', tag_html, re.IGNORECASE):
        return re.sub(r'\baria-label\s*=\s*(?:""|\'\')', f'aria-label="{label_val}"', tag_html, count=1, flags=re.IGNORECASE)
    return re.sub(rf"^<{tag_name}\b", f'<{tag_name} aria-label="{label_val}"', tag_html, count=1, flags=re.IGNORECASE)


class _WCAGInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.has_html_tag = False
        self.has_html_lang = False
        self.label_fors: set[str] = set()
        self.inputs: list[dict[str, str]] = []
        self.textareas: list[dict[str, str]] = []
        self.selects: list[dict[str, str]] = []
        self.imgs: list[dict[str, str]] = []
        self.undersized_targets: list[str] = []
        self.low_contrast_elements: list[str] = []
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
        elif t == "textarea":
            self.textareas.append(ad)
        elif t == "select":
            self.selects.append(ad)
        elif t == "button":
            self._in_button = True
            self._btn_has_aria = bool(ad.get("aria-label", "").strip() or ad.get("aria-labelledby", "").strip() or ad.get("title", "").strip())
            self._btn_text = []

        style = ad.get("style", "")
        if style:
            fg, bg = _extract_inline_colors(style)
            if fg is not None and bg is not None:
                ratio = _contrast_ratio(fg, bg)
                if ratio < 4.5:
                    self.low_contrast_elements.append(f"{t}:ratio={ratio:.2f}")
        if t in ("button", "a", "input") or ad.get("role") == "button":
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

    for tag, items, label_val, code in (
        ("input", inspector.inputs, "Form input", "WCAG_1_3_1_UNLABELED_INPUT"),
        ("textarea", inspector.textareas, "Text area", "WCAG_1_3_1_UNLABELED_TEXTAREA"),
        ("select", inspector.selects, "Selection menu", "WCAG_1_3_1_UNLABELED_SELECT"),
    ):
        missing = False
        for el in items:
            if not (el.get("aria-label", "").strip() or el.get("aria-labelledby", "").strip() or (el.get("id") and el["id"] in inspector.label_fors)):
                missing = True
                violations.append({"code": code, "detail": f"Unlabeled <{tag} name='{el.get('name', '')}'>."})
        if missing:
            fixed = re.sub(
                rf"<{tag}\b[^>]*>",
                lambda m, t=tag, lv=label_val: _inject_missing_aria_label(m.group(0), t, lv, inspector.label_fors),
                fixed,
                flags=re.IGNORECASE,
            )

    if inspector.low_contrast_elements:
        violations.append({"code": "WCAG_1_4_3_LOW_CONTRAST", "detail": ", ".join(inspector.low_contrast_elements)})

        def _fix_style_contrast(sm: re.Match[str]) -> str:
            body = sm.group(3)
            fg, bg = _extract_inline_colors(body)
            if fg is None or bg is None or _contrast_ratio(fg, bg) >= 4.5:
                return sm.group(0)
            replacement_fg = "#000000" if _contrast_ratio((0, 0, 0), bg) >= _contrast_ratio((255, 255, 255), bg) else "#ffffff"
            parts: list[str] = []
            for decl in body.split(";"):
                if ":" in decl:
                    p, v = decl.split(":", 1)
                    if p.strip().lower() == "color" and CSS_COLOR_TOKEN_RE.search(v):
                        parts.append(f"{p}:{CSS_COLOR_TOKEN_RE.sub(replacement_fg, v, count=1)}")
                        continue
                parts.append(decl)
            return f"{sm.group(1)}{sm.group(2)}{';'.join(parts)}{sm.group(2)}"

        fixed = STYLE_ATTR_RE.sub(_fix_style_contrast, fixed)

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
    def _labeled(el: dict[str, str]) -> bool:
        return bool(el.get("aria-label", "").strip() or el.get("aria-labelledby", "").strip() or (el.get("id") and el["id"] in recheck.label_fors))

    after_ok = (
        (not recheck.has_html_tag or recheck.has_html_lang)
        and recheck.unlabeled_buttons == 0
        and not recheck.undersized_targets
        and not recheck.low_contrast_elements
        and all(bool(i.get("alt", "").strip()) for i in recheck.imgs)
        and all(_labeled(el) for el in (*recheck.inputs, *recheck.textareas, *recheck.selects))
    )
    return {
        "compliant_before": len(violations) == 0,
        "compliant_after": after_ok,
        "violations": violations,
        "synthesized_alts": synthesized_alts,
        "fixed_html": fixed,
    }
