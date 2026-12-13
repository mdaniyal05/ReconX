from __future__ import annotations

from reconx.config import TEMPLATE_DIR
from reconx.core.exceptions import ReconXError
from reconx.core.models import Assessment
from reconx.core.serialization import to_serializable
from reconx.reporting.report_builder import (
    collect_vulnerabilities,
    duration_seconds,
    summarize,
)

try:
    import jinja2
except ImportError:
    jinja2 = None

TEMPLATE_NAME = "report.html.j2"


def render(assessment: Assessment) -> str:
    if jinja2 is None:
        raise ReconXError("HTML reports require the 'jinja2' package. Install requirements.txt.")
    environment = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template(TEMPLATE_NAME)
    return template.render(
        assessment=to_serializable(assessment),
        summary=summarize(assessment),
        vulnerabilities=to_serializable(collect_vulnerabilities(assessment)),
        duration=duration_seconds(assessment),
    )
