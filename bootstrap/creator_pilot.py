"""Reduce fresh responses to source-specific observations for a local pilot."""


def observations(results, *, manifest_received):
    """No identifiers, credentials, drafts, timestamps or publication decisions."""
    summary = {}
    if "youtube" in results:
        row = results["youtube"]
        selected, matched = row.get("selected"), row.get("matched")
        outcome = "unconfirmed"
        if (type(selected) is int and type(matched) is int and 0 <= matched <= selected
                and selected > 0 and row.get("status") in ("responded", "empty", "missing")):
            if row.get("source") == "simulated":
                outcome = "simulated"
            elif row.get("source") == "youtube_api":
                if matched == selected and row["status"] == "responded":
                    outcome = "matched"
                elif matched < selected and row["status"] in ("empty", "missing"):
                    outcome = "different"
        summary["youtube"] = outcome
    if "website" in results:
        status = results["website"].get("status")
        outcome = "unconfirmed"
        if status in ("current", "changed"):
            if manifest_received is True:
                outcome = "matched" if status == "current" else "different"
            elif manifest_received is False:
                outcome = "simulated"
        summary["website"] = outcome
    return summary
