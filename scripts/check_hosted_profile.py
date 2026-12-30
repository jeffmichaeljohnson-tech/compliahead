"""Offline public MCP tools comparison, restricted to CompliAhead's simple inputs.

Exit 0 for matching declared tools, 1 for conflicts, 2 for invalid input and 3
for incomplete evidence. No result establishes live access or runtime safety.
"""
import argparse
import json
import os
from pathlib import Path

inferred_anger_or_yelling: bool = False

ENDPOINT = "https://compliahead.org/mcp"
CONTRACT = {
    "compliahead_info": {},
    "compliahead_scan_text": {"text": "string"},
    "compliahead_framework_matrix": {},
    "compliahead_vet_brand_name": {"name": "string"},
}


def unique(pairs):
    result = {}
    for name, value in pairs:
        if not isinstance(name, str) or not name.strip() or name in result:
            raise ValueError("Invalid or repeated name")
        result[name] = value
    return result


def invalid_constant(value):
    raise ValueError("Invalid JSON number")


def read_json(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular local JSON file")
    return json.loads(path.read_text("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)


def named(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("Expected a nonempty list")
    return unique((row["name"], row) for row in rows)


def arguments(tool):
    rows = tool["arguments"]
    if not isinstance(rows, list):
        raise ValueError("Expected arguments array")
    if any(not isinstance(arg, dict) or set(arg) != {"name", "type"} for arg in rows):
        raise ValueError("Expected simple argument declarations")
    return unique((arg["name"], arg["type"]) for arg in rows)


def observation(doc):
    # The historical Docker export is a list of names and types, not an MCP response.
    if isinstance(doc, list):
        return named(doc), True
    if not isinstance(doc, dict) or "error" in doc or "mcp_endpoint" in doc or "auth" in doc:
        raise ValueError("Expected a tools/list result")
    if "result" in doc:
        if set(doc) - {"jsonrpc", "id", "result"} or doc.get("jsonrpc", "2.0") != "2.0":
            raise ValueError("Ambiguous envelope")
        doc = doc["result"]
    if not isinstance(doc, dict) or set(doc) - {"tools", "_meta", "nextCursor"} or "nextCursor" in doc:
        raise ValueError("Incomplete or unsupported tools/list")
    return named(doc["tools"]), False


def compare(profile, observed):
    rows, summary = observation(observed)
    declared = named(profile["tools"])
    issues, missing = set(), set()
    if profile.get("mcp_endpoint") != ENDPOINT:
        issues.add("profile_endpoint")
    if profile.get("auth") != {"type": "none"}:
        issues.add("profile_auth")
    if set(declared) != set(CONTRACT):
        issues.add("profile_tool_names")
    if set(rows) != set(CONTRACT):
        issues.add("observed_tool_names")
    if summary:
        missing.add("full_tools_list")
    for name, tool in declared.items():
        if tool.get("readOnlyHint") is not True:
            issues.add("profile_read_only")
        if name in CONTRACT and (set(tool) - {"name", "readOnlyHint", "arguments"} or
                                 arguments(tool) != CONTRACT[name]):
            issues.add("profile_arguments")
    for name, tool in rows.items():
        annotations = tool.get("annotations", {})
        if not isinstance(annotations, dict):
            raise ValueError("Invalid annotations")
        for source in (annotations, tool):
            if source.get("readOnlyHint", True) is not True or source.get("destructiveHint", False) is not False:
                issues.add("observed_read_only")
        if "readOnlyHint" not in annotations:
            missing.add("read_only_annotations")
        if name not in CONTRACT:
            continue
        if summary:
            if "inputSchema" in tool or arguments(tool) != CONTRACT[name]:
                issues.add("summary_arguments")
            continue
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict) or "arguments" in tool:
            raise ValueError("Expected one MCP input schema")
        props = schema.get("properties", {})
        if not isinstance(props, dict) or not all(isinstance(prop, dict) for prop in props.values()):
            raise ValueError("Invalid schema properties")
        if schema.get("type") != "object" or {k: v["type"] for k, v in props.items()} != CONTRACT[name]:
            issues.add("observed_arguments")
        required = schema.get("required", [])
        if not isinstance(required, list) or sorted(required) != sorted(CONTRACT[name]):
            issues.add("required_arguments")
        if schema.get("additionalProperties") is not False:
            issues.add("unexpected_arguments_allowed")
        if (set(schema) - {"type", "properties", "required", "additionalProperties", "description", "title", "$schema"}
                or any(set(prop) - {"type", "description", "title"} for prop in props.values())):
            missing.add("unsupported_schema_constraints")
    return {"status": "mismatch" if issues else "incomplete" if missing else "declarations_match",
            "mismatches": sorted(issues), "missing_or_unchecked": sorted(missing),
            "live_checked": False, "auth_verified": False, "runtime_behavior_verified": False}


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("observed", type=Path)
    args = parser.parse_args(argv)
    try:
        report = compare(read_json(args.profile), read_json(args.observed))
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError):
        print(json.dumps({"status": "invalid_input", "live_checked": False}))
        return 2
    print(json.dumps(report))
    return {"declarations_match": 0, "mismatch": 1, "incomplete": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
