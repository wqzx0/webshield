from __future__ import annotations

import re


RULES: tuple[tuple[str, re.Pattern[str], int], ...] = (
    ("path-traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e%252e)", re.IGNORECASE), 4),
    ("null-byte", re.compile(r"(%00|\x00)", re.IGNORECASE), 4),
    ("script-like-input", re.compile(r"(<\s*script|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE), 4),
    ("sql-like-input", re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+1\s*=\s*1|--|/\*|\*/|;\s*drop\b)", re.IGNORECASE), 3),
    ("shell-metacharacters", re.compile(r"(\|\||&&|;\s*(cat|curl|wget|bash|sh)\b)", re.IGNORECASE), 3),
    ("excessive-url-encoding", re.compile(r"(%[0-9a-f]{2}.*){8,}", re.IGNORECASE), 2),
)


MAX_USER_AGENT_LENGTH = 512
