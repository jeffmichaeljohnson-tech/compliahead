"""Local review prompts from the current scan. Never open files or infer legal status."""

from __future__ import annotations

import io
import json
import re
import tokenize
import tomllib
from pathlib import PurePosixPath

from bootstrap.recon_signatures import PERSONAL_DATA_PATTERNS
from shields.redaction_primitives import SECRET_SCAN_REGEXES

_PYTHON = {
    "openai": "OpenAI", "anthropic": "Anthropic", "google.genai": "Google Gen AI",
    "google.generativeai": "Google Generative AI", "langchain": "LangChain",
    "langgraph": "LangGraph", "elevenlabs": "ElevenLabs", "replicate": "Replicate",
    "transformers": "Transformers", "vapi": "Vapi",
}
_JS = {
    "openai": "OpenAI", "@ai-sdk/openai": "OpenAI", "@anthropic-ai/sdk": "Anthropic",
    "@google/genai": "Google Gen AI", "@google/generative-ai": "Google Generative AI",
    "langchain": "LangChain", "replicate": "Replicate", "@huggingface/transformers": "Transformers",
    "@langchain/core": "LangChain", "@langchain/langgraph": "LangGraph", "@xenova/transformers": "Transformers",
    "@vapi-ai/web": "Vapi", "@vapi-ai/server-sdk": "Vapi", "@elevenlabs/elevenlabs-js": "ElevenLabs",
}
_SDK_IDS = {name: module.replace(".", "-") for module, name in _PYTHON.items()}
SDK_MARKERS = frozenset(_SDK_IDS.values())


def _sdk_signal(name, kind, line=None):
    source = "dependency" if kind == "dependency" else "sdk"
    return source + ":" + _SDK_IDS[name], name + " " + kind, line


# Consume comments and strings before looking for another statement start.
# Keep import clauses bounded and leave arbitrary expressions uninterpreted.
_JS_TOKENS = re.compile(
    r"""//[^\n]*|/\*.*?(?:\*/|\Z)|"""
    r"""`(?:[^`\\]++|\\.)*+(?:`|\Z)|"""
    r"""'(?:[^'\\\n]++|\\.)*+'?|"(?:[^"\\\n]++|\\.)*+"?|"""
    r"""^[ \t]*(?:import\b\s*+(?:[\w$*,{}\s]{1,512}?\bfrom\s*+)?|"""
    r"""(?:const|let|var)[ \t]+[^;=\n]{1,160}=[ \t]*require\(\s*+)"""
    r"""(?P<quote>['"])(?P<module>[^'"\n]{1,96})(?P=quote)"""
    r"""|^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+"""
    r"""(?P<field>[\w$]{1,96}|\{[\w$:,\t ]{1,256}\})"""
    r"""(?:[ \t]*:[\w$.,<>\[\]\t ]{1,128})?[ \t]*+=(?!\s*require\s*\()""",
    re.M | re.S,
)
_PY_MODULE = re.compile(r"\w+(?:\.\w+)*")
_DATA_NAMES = {"data:" + group: re.compile(pattern, re.I) for group, pattern in PERSONAL_DATA_PATTERNS.items()}
_FIELD_LABEL = "An account or personal data field name"


def _js_data_groups(binding):
    """Match simple initialized names and object bindings without inspecting values."""
    for part in binding.strip("{}").split(","):
        name = part.partition(":")[0].strip()
        field = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
        if "_" in field:
            yield from (key for key, pattern in _DATA_NAMES.items() if pattern.fullmatch(field))


def _python_signals(text):
    """Check import statements and identifiers, excluding documentation and comments."""
    if "google" not in text and not any(name in text for name in _PYTHON) and not any(p.search(text) for p in _DATA_NAMES.values()):
        return
    mode = None
    expecting_module = False
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            word = token.string
            if token.type == tokenize.NEWLINE or word == ";":
                mode, expecting_module = None, False
            elif word == "," and mode in ("import", "google_names"):
                expecting_module = True
            elif word == "(" and mode == "google_names":
                continue
            elif token.type == tokenize.OP and expecting_module:
                # Relative imports refer to the project, not an installed SDK.
                expecting_module = False
            elif token.type == tokenize.NAME:
                if word == "from":
                    mode, expecting_module = "from", True
                    pending, from_google = None, False
                elif word == "import":
                    # In "from helpers import openai", openai is a local name.
                    if mode == "from":
                        if pending:
                            yield pending
                        mode, expecting_module = ("google_names" if from_google else "names"), from_google
                    else:
                        mode, expecting_module = "import", True
                elif expecting_module:
                    expecting_module = False
                    module = _PY_MODULE.match(token.line, token.start[1])
                    path = module[0] if module else word
                    if mode == "from":
                        from_google = path == "google"
                    if mode == "google_names":
                        path = "google." + word
                    base = ".".join(path.split(".")[:2]) if path.startswith("google.") else word
                    name = _PYTHON.get(base)
                    if name:
                        signal = _sdk_signal(name, "import", token.start[0])
                        if mode == "from":
                            pending = signal
                        else:
                            yield signal
                for key, pattern in _DATA_NAMES.items():
                    if pattern.fullmatch(word):
                        yield key, _FIELD_LABEL, token.start[0]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # Only report the tokens actually observed before tokenization stopped.
        return


# Only direct declarations in the scanned file. Never follow includes, URLs or paths.
_PACKAGES = {key.replace(".", "-"): label for key, label in _PYTHON.items()}
_REQUIREMENT = re.compile(
    r"([a-zA-Z0-9_.-]+)(?:\s*\[[a-zA-Z0-9_., -]+\])?\s*"
    r"(.*)"
)
_SPECIFIER = re.compile(
    r"(?:===|==|!=|<=|>=|~=|<|>)\s*[a-zA-Z0-9.*+!_-]+"
)


def _declared_sdk(spec):
    if not isinstance(spec, str) or len(spec) > 2048:
        return None
    requirement = spec.partition(";")[0].strip()
    match = _REQUIREMENT.fullmatch(requirement)
    if match and (not match[2] or all(_SPECIFIER.fullmatch(c.strip()) for c in match[2].split(","))):
        return _PACKAGES.get(re.sub(r"[-_.]+", "-", match[1].lower()))
    return None


def _python_dependencies(path, text):
    if path.name != "pyproject.toml":
        for line, raw in enumerate(text.splitlines(), 1):
            name = _declared_sdk(raw.partition("#")[0])
            if name:
                yield _sdk_signal(name, "dependency", line)
        return
    try:
        doc = tomllib.loads(text)
    except (ValueError, RecursionError):
        yield "manifest", "Could not parse a Python project file as TOML", None
        return
    project = doc.get("project", {})
    deps = project.get("dependencies", []) if isinstance(project, dict) else None
    if not isinstance(deps, list) or not all(isinstance(item, str) for item in deps):
        yield "manifest", "Could not read the Python project dependency list", None
        return
    for spec in deps:
        name = _declared_sdk(spec)
        if name:
            yield _sdk_signal(name, "dependency")
    poetry = doc
    for field in ("tool", "poetry", "dependencies"):
        poetry = poetry.get(field, {}) if isinstance(poetry, dict) else {}
    if isinstance(poetry, dict):
        for key, value in poetry.items():
            if not (isinstance(value, str) and value.strip() or
                    isinstance(value, dict) and value.get("version") and not value.get("optional")):
                continue
            name = _PACKAGES.get(re.sub(r"[-_.]+", "-", key.lower()))
            if name:
                yield _sdk_signal(name, "dependency")


def _patterns(path, text):
    ext = path.suffix.lower()
    if ext == ".py":
        yield from _python_signals(text)
    elif ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        found = set()
        for match in _JS_TOKENS.finditer(text):
            name = _JS.get(match["module"])
            if name and name not in found:
                yield _sdk_signal(name, "import pattern", text.count("\n", 0, match.start()) + 1)
                found.add(name)
            elif match["field"]:
                for key in _js_data_groups(match["field"]):
                    if key not in found:
                        yield key, _FIELD_LABEL, text.count("\n", 0, match.start()) + 1
                        found.add(key)
    elif path.name == "pyproject.toml" or (ext == ".txt" and path.name.startswith("requirements")):
        yield from _python_dependencies(path, text)
    elif path.name == "package.json":
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            yield "manifest", "Could not parse a package manifest as JSON", None
            return
        if not isinstance(doc, dict):
            yield "manifest", "Expected a JSON object in a package manifest", None
            return
        deps = doc.get("dependencies")
        if "dependencies" in doc and not isinstance(deps, dict):
            yield "manifest", "Could not read the package dependency list", None
        if isinstance(deps, dict):
            for key, name in _JS.items():
                if isinstance(deps.get(key), str) and deps[key].strip():
                    yield _sdk_signal(name, "dependency")
        if doc.get("private") is not True and isinstance(doc.get("name"), str) and doc["name"].strip():
            if "license" not in doc and "licenses" not in doc:
                yield "package", "No license field in a named package manifest", None


def classify_sample(text):
    """Separate undecodable bytes from real text without joining adjacent tokens."""
    clean, errors = re.subn(r"[\udc80-\udcff]", "\ufffd", text)
    return clean, not errors and "\0" not in clean


def collect_signals(signals, rel, text):
    """Keep one location per signal. No source snippets, arbitrary identifiers or values."""
    if "\0" in text:
        return
    for key, label, line in _patterns(PurePosixPath(rel), text):
        signals.setdefault(key, (label, rel, line))
        group = key.partition(":")[0]
        if group in ("sdk", "dependency"):
            signals.setdefault(group, (label, rel, line))


def review_inventory(recon):
    """Use the same source signals as Studio prompts without changing the publication scan."""
    signals = recon.pop("review_signals", {})
    recon["data_field_pattern_count"] = sum(key in _DATA_NAMES for key in signals)
    recon["detected_ai_sdks"] = sorted(name for name in SDK_MARKERS
                                      if "sdk:" + name in signals or "dependency:" + name in signals)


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
        from bootstrap.recon_lockfile_scanner import format_credential_finding
        ev_text, act_text, refs = format_credential_finding(matches, _location)
        add("credentials", "review", "Check possible credentials", ev_text, act_text, *refs)

    docs = [doc for doc in recon.get("policy_documents", []) if not doc["provider"]]
    if "manifest" in signals:
        label, path, _ = signals["manifest"]
        add("manifest", "unknown", "Review the dependency file", label + ".",
            "Check the file format and dependency list, then scan again.", _location(path))
    sdk = signals.get("sdk") or signals.get("dependency")
    data = next((cue for key, cue in signals.items() if key in _DATA_NAMES), None)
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
        if sdk and not signals.get("sdk"):
            reason += "The declaration alone does not show whether the package runs. "
        refs = [_location(*cue[1:])] if cue else []
        if data and kind == "privacy":
            if sdk:
                refs.append(_location(*data[1:]))
                reason += "Also found a possible personal data field. "
            reason += "A field name alone cannot confirm data collection. "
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
            action = ("Check whether the AI feature sends data, who receives it and what the notice explains."
                      if sdk else "Check what data is collected, if any, and compare its use and retention with the notice.")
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
            summary = f"Found markers in samples or sidecars for {len(marked)} of {len(media)} media files."
            if errors:
                summary += f" No marker detected in {len(unmarked)}. Incomplete samples: {len(errors)}."
        add("media", state, "Media sources", summary,
            ("Check the media and sidecar files, then scan again." if errors else
             "Compare the originals with your source records. Markers alone cannot confirm authorship or usage rights."),
            *(_location(p) for p in (unmarked[:3] or sorted(errors)[:3] or marked[:3])))

    priority = {"review": 0, "unknown": 1, "observed": 2}
    rows.sort(key=lambda row: priority[row["state"]])
    return rows, locations
