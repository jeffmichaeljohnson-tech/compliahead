---
description: Run the CompliAhead local compliance gap check and publish-readiness gate
---

# CompliAhead compliance check

1. Run `python3 -I ./compliahead readiness` from the workspace root and report the failing requirement IDs.
2. Call `compliahead_scan_content` on the `compliahead` MCP server for any drafted content, and list each finding with its epistemic tier.
3. Run `python3 -I ./compliahead publish-check` before any release, tag, package upload or deploy command.
4. Stop when `publish-check` reports the release as not allowed. Do not retry with altered arguments.
5. Report results as facts and open questions. Conformity: NOT CLAIMED.
