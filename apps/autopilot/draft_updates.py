"""Prepare local text additions without changing a project, account or release."""
from bootstrap.launch_review import review_launch
from bootstrap.media_credits import compose


def additions(review, draft):
    """Only suggest wording cleared for a corrected export by the current review.

    Return just the suffix. The editor owns the original and undo state. No
    download revision, eligibility or grant is inferred from this preview.
    """
    if review.get("preview_only") is not True:
        raise ValueError("Expected a local preview")
    rows = []
    for row in review["rows"]:
        if (row["status"] != "held" or row["reasons"] != ["MISSING_CREDITS"]
                or row["attribution"] != "missing" or row["checks"] or not row["missing"]
                or "ATTRIBUTION.txt" not in row.get("formats", {})):
            continue
        corrected = compose(draft, row["missing"])
        if corrected != draft and len(corrected) <= 262144:
            rows.append(dict(id=row["id"], label=row["label"], append=corrected[len(draft):]))
    return rows


def preview_updates(connections, *, accounts, files, software, text_only, draft):
    """Reuse the same scoped inventory, evidence and project checks as manual review."""
    if software != [] or text_only is not False or not accounts or not files:
        raise ValueError("Choose media and accounts for a local preview")
    result = review_launch(connections, accounts=accounts, files=files, draft=draft,
                           software=[], text_only=False)
    return dict(preview_only=True, updates=additions(result, draft))
