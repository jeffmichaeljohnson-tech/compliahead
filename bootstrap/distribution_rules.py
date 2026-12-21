"""Host-specific distribution choices. A project flag requests a check, never permission."""

PROMOTION = "youtube_paid_promotion"
CHECK = "YOUTUBE_PAID_PROMOTION"
SOURCE = "https://support.google.com/youtube/answer/154235?hl=en"


def guidance(facts):
    answer = facts[PROMOTION]
    if answer is False or (answer is None and facts["endorsement"] is not True):
        return []
    detail = ("Before delivery, verify the Paid promotion setting in YouTube Studio for each branded video. "
              "The connected host must confirm this check for each export. Review the in-video disclosure separately."
              if answer is True else
              "Does this project distribute branded videos on YouTube? If so, enable the YouTube paid promotion check in review settings.")
    return [dict(title="YouTube paid promotion", detail=detail, source_url=SOURCE,
                 source_label="YouTube Help · Branded content and disclosure labels")]


def release_requirements(facts, destination, route):
    """Bind only this destination's selection to the release, including the active check."""
    selected = facts.copy()
    if destination != "youtube_studio":
        selected.pop(PROMOTION)
        return selected, ()
    if route != "video":
        raise ValueError("YouTube requires the video route")
    return selected, (CHECK,) if selected[PROMOTION] is True else ()
