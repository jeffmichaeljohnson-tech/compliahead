"""
Ecosystem Adapters pack: pure-stdlib metric and schema adapters for the LF AI & Data ecosystem
(AIF360 four-fifths ratio, UQ360 split-conformal interval, AIX360 Art. 86 counterfactual delta,
Milvus/Feast GDPR Art. 17 purge receipt structure check). No LF AI & Data package is imported.
"""

from __future__ import annotations

ENABLED: bool = False
PACK_ID: str = "ecosystem_adapters"
DESCRIPTION: str = "Stdlib fairness, conformal interval, counterfactual and purge-receipt helpers"
