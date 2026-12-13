from __future__ import annotations

import json

from reconx.core.models import Assessment
from reconx.core.serialization import to_serializable
from reconx.reporting.report_builder import summarize


def render(assessment: Assessment) -> str:
    payload = {
        "summary": summarize(assessment),
        "assessment": to_serializable(assessment),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
