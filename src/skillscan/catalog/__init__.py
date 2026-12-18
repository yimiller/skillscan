"""Built-in rule catalog.

Each module in this package registers a group of rules as an import side
effect. Split by category group so the catalog stays reviewable — a rule file
is a security policy, not an implementation detail.
"""

from __future__ import annotations

from . import (  # noqa: F401  (import order is irrelevant; each registers rules)
    destructive,
    exfiltration,
    exec_net,
    guardrail,
    hidden,
    metadata,
    override,
    secrets,
    social,
)
