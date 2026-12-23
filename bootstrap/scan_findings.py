"""Local review prompts from the current scan. Never open files or infer legal status."""

from __future__ import annotations

import io
import json
import re
import tokenize
from pathlib import PurePosixPath

from bootstrap.recon_signatures import PERSONAL_DATA_PATTERNS
from shields.redaction_primitives import SECRET_SCAN_REGEXES

_PYTHON = {
    "openai": "OpenAI", "anthropic": "Anthropic", "google.genai": "Google Gen AI",
    "google.generativeai": "Google Generative AI", "langchain": "LangChain",
    "langgraph": "LangGraph", "elevenlabs": "ElevenLabs", "replicate": "Replicate",
    "transformers": "Transformers",
}
_JS = {
    "openai": "OpenAI", "@ai-sdk/openai": "OpenAI", "@anthropic-ai/sdk": "Anthropic",
    "@google/genai": "Google Gen AI", "@google/generative-ai": "Google Generative AI",
    "langchain": "LangChain", "replicate": "Replicate", "@huggingface/transformers": "Transformers",
}
_JS_IMPORT = re.compile(
    r"""^[ \t]*(?:import[ \t]+(?:[^;'"\n]{1,240}?[ \t]+from[ \t]*)?|"""
    r"""(?:const|let|var)[ \t]+[^;=\n]{1,160}=[ \t]*require\([ \t]*)['"]([^'"\n]{1,96})['"]""",
    re.M,
)
_PY_IMPORT = re.compile(r"^[ \t]*(?:import|from)[ \t]+([\w.]+)", re.M)
_DATA_NAMES = tuple(re.compile(pattern, re.I) for pattern in PERSONAL_DATA_PATTERNS.values())


def _python_signals(text):
    """Check import statements and identifiers, excluding documentation and comments."""
    if not any(name in text for name in _PYTHON) and not any(p.search(text) for p in _DATA_NAMES):
        return
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type != tokenize.NAME:
                continue
            if token.string in ("import", "from"):
                match = _PY_IMPORT.match(token.line)
                if match and token.start[1] == len(token.line) - len(token.line.lstrip(" \t")):
                    module = match[1]
                    name = _PYTHON.get(module) or _PYTHON.get(module.split(".")[0])
                    if name:
                        yield "sdk", name + " import", token.start[0]
            elif any(p.fullmatch(token.string) for p in _DATA_NAMES):
                yield "data", "An account or personal data field name", token.start[0]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # Only report the tokens actually observed before tokenization stopped.
        return


def _patterns(path, text):
    if path.suffix == ".py":
        yield from _python_signals(text)
    elif path.suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        # Commented examples are common in starter projects. Scan each gap once.
        offset, comment = 0, False
        for match in _JS_IMPORT.finditer(text):
            start = text.rfind("/*", offset, match.start())
            end = text.rfind("*/", offset, match.start())
            if start != end:
                comment = start > end
            offset = match.end()
            if match[1] in _JS and not comment:
                yield "sdk", _JS[match[1]] + " import pattern", text.count("\n", 0, match.start()) + 1
                break
    elif path.name == "package.json":
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(doc, dict):
            return
        deps = doc.get("dependencies")
        if isinstance(deps, dict):
            for key, name in _JS.items():
                if isinstance(deps.get(key), str) and deps[key].strip():
                    yield "sdk", name + " dependency", None
                    break
        if doc.get("private") is not True and isinstance(doc.get("name"), str) and doc["name"].strip():
            if "license" not in doc and "licenses" not in doc:
                yield "package", "No license field in a named package manifest", None


def collect_signals(signals, rel, text):
    """Keep one location per signal. No source snippets, arbitrary identifiers or values."""
    if "\0" in text:
        return
    for key, label, line in _patterns(PurePosixPath(rel), text):
        signals.setdefault(key, (label, rel, line))


def _location(path, line=None):
    if not path or len(path) > 300 or any(not c.isprintable() for c in path):
        return ""
    if any(pattern.search(path) for _, pattern in SECRET_SCAN_REGEXES):
        return ""
    return path + (f":{line}" if line else "")


def project_review(recon, limited):
    """Return exportable observations and separate, local-only example locations."""
    rows, locations = [], {}
    signals = recon.get("review_signals", {})
    incomplete = bool(recon.get("unreadable_count") or recon.get("oversized_count"))
    scope = "selected folders" if limited else "scanned project files"

    def add(key, state, title, evidence, action, *examples):
        rows.append(dict(id=key, state=state, title=title, evidence=evidence, action=action))
        locations[key] = list(dict.fromkeys(x for x in examples if x))[:3]

    matches = recon.get("secret_exposures", [])
    if matches:
        paths = sorted({item["path"] for item in matches})
        add("credentials", "review", "Check possible credentials",
            f"Files matching a credential pattern: {len(paths)}. Values are hidden.",
            "Check whether each match is a real credential or sample data before sharing files.",
            *(_location(path) for path in paths[:3]))

    docs = [doc for doc in recon.get("policy_documents", []) if not doc["provider"]]
    sdk, data = signals.get("sdk"), signals.get("data")
    for kind, label in (("privacy", "Privacy notice"), ("terms", "Terms of use")):
        relevant = [doc for doc in docs if doc["kind"] == kind]
        cue = sdk or (data if kind == "privacy" else None)
        if not cue and not relevant:
            continue

        def missing(doc):
            if not doc["has_text"]:
                return ["20 characters of visible text"]
            needs = []
            if sdk and not doc["ai_mentioned"]:
                needs.append("an AI reference")
            if kind == "privacy" and (sdk or data) and not doc["data_mentioned"]:
                needs.append("data handling language")
            return needs

        best = min(relevant, key=lambda doc: (bool(missing(doc)), not doc["has_text"], len(missing(doc))), default=None)
        reason = f"{cue[0]} found. " if cue else ""
        refs = [_location(*cue[1:])] if cue else []
        if best:
            refs.append(_location(best["path"]))
            needs = missing(best)
            if needs:
                state = "review"
                reason += "The scan did not find " + " or ".join(needs) + " in the project document."
            else:
                state = "observed"
                reason += "Found " + ("matching wording" if cue else "visible text") + " in a project document."
        else:
            state = "unknown" if incomplete or limited else "review"
            reason += f"No readable {label.lower()} identified in {scope}."
        if kind == "privacy":
            action = ("Check what the AI feature sends, who receives it and whether the notice explains this."
                      if sdk else "Compare the notice with the data collected and how long it is kept.")
        else:
            action = ("Check how the terms describe AI features and use of generated content."
                      if sdk else "Confirm this is the version your users see.")
        if not best and incomplete:
            action = "Resolve skipped files and rescan before drawing conclusions."
        elif not best and limited:
            action = "Check whether the document is outside the selected folders."
        add(kind, state, label, reason, action, *refs)

    if "package" in signals:
        label, path, _ = signals["package"]
        add("package", "review", "Check package licensing", label + ".",
            "Compare package.json with the project license and confirm how the package will be distributed.",
            _location(path))

    media = recon.get("synthetic_media_files", [])
    if media:
        errors = set(recon.get("media_read_errors", []))
        unmarked = [p for p in recon.get("unsigned_synthetic_media", []) if p not in errors]
        marked = recon.get("signed_synthetic_media", [])
        state = "review" if unmarked else "unknown" if errors else "observed"
        if len(media) == 1:
            summary = ("Could not finish reading the media or its sidecar." if errors else
                       "No provenance marker detected in the media sample or its sidecar." if unmarked else
                       "A provenance marker was present in the sample or its sidecar.")
        else:
            summary = f"Provenance markers found in {len(marked)} of {len(media)} media files."
            if errors:
                summary += f" No marker detected in {len(unmarked)}. Incomplete samples: {len(errors)}."
        add("media", state, "Media sources", summary,
            ("Check the media and sidecar files, then scan again." if errors else
             "Compare the originals with your source records. Markers alone cannot confirm authorship or usage rights."),
            *(_location(p) for p in (unmarked[:3] or sorted(errors)[:3] or marked[:3])))

    priority = {"review": 0, "unknown": 1, "observed": 2}
    rows.sort(key=lambda row: priority[row["state"]])
    return rows, locations
