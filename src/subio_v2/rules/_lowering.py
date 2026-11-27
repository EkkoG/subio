"""Shared dialect-lowering helpers used across rule output renderers."""

from __future__ import annotations


def canonical_process_matcher(matcher: str) -> tuple[str, str]:
    """Lower Surge/Stash PROCESS-NAME syntax into canonical Mihomo/sing-box form."""
    has_wildcard = "*" in matcher or "?" in matcher
    if matcher.startswith("/"):
        if matcher.endswith("/"):
            return "PROCESS-PATH-WILDCARD", f"{matcher}*"
        if has_wildcard:
            return "PROCESS-PATH-WILDCARD", matcher
        return "PROCESS-PATH", matcher
    if has_wildcard:
        return "PROCESS-NAME-WILDCARD", matcher
    return "PROCESS-NAME", matcher
