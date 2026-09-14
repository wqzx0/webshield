from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote

from .rules import MAX_USER_AGENT_LENGTH, RULES


SELECTED_HEADERS = {
    "user-agent",
    "referer",
    "origin",
    "content-type",
    "x-requested-with",
}


@dataclass(slots=True)
class DetectionResult:
    risk_score: int = 0
    reasons: list[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return ", ".join(sorted(set(self.reasons))) if self.reasons else "normal"


def _flatten_json(value: object) -> list[str]:
    if isinstance(value, dict):
        items: list[str] = []
        for key, nested in value.items():
            items.append(str(key))
            items.extend(_flatten_json(nested))
        return items
    if isinstance(value, list):
        items = []
        for nested in value:
            items.extend(_flatten_json(nested))
        return items
    return [str(value)]


def _safe_decode(value: str) -> str:
    decoded = value
    for _ in range(2):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    return decoded


class RequestDetector:
    """Apply conservative pattern checks and return a risk score."""

    def inspect(
        self,
        *,
        path: str,
        query_string: str,
        headers: dict[str, str],
        body: bytes,
    ) -> DetectionResult:
        values = [path, _safe_decode(path), _safe_decode(query_string)]

        for key, value in headers.items():
            if key.lower() in SELECTED_HEADERS:
                values.append(value)

        content_type = headers.get("content-type", "")
        values.extend(self._extract_body_values(body, content_type))

        result = DetectionResult()
        user_agent = headers.get("user-agent", "")
        if not user_agent:
            result.risk_score += 2
            result.reasons.append("missing-user-agent")
        elif len(user_agent) > MAX_USER_AGENT_LENGTH:
            result.risk_score += 2
            result.reasons.append("unusual-user-agent-length")
        elif any(ord(char) < 32 for char in user_agent):
            result.risk_score += 2
            result.reasons.append("malformed-user-agent")

        for value in values:
            decoded = _safe_decode(str(value))
            for name, pattern, score in RULES:
                if pattern.search(decoded):
                    result.risk_score += score
                    result.reasons.append(name)

        return result

    def _extract_body_values(self, body: bytes, content_type: str) -> list[str]:
        if not body:
            return []

        preview = body[:4096].decode("utf-8", errors="replace")
        if "application/json" in content_type:
            try:
                parsed = json.loads(preview)
            except json.JSONDecodeError:
                return [preview]
            return _flatten_json(parsed)

        if "application/x-www-form-urlencoded" in content_type:
            parsed = parse_qs(preview, keep_blank_values=True)
            values: list[str] = []
            for key, entries in parsed.items():
                values.append(key)
                values.extend(entries)
            return values

        return [preview]
