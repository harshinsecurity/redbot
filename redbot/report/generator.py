"""Report generation — JSON and HTML output."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from redbot.config import ScanResult

_TEMPLATES_DIR = Path(__file__).parent / "templates"


class ReportGenerator:
    """Generates JSON and HTML reports from scan results."""

    def __init__(self):
        self._env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=True,  # Always escape — prevents XSS from agent responses
        )

    def generate_json(self, result: ScanResult) -> str:
        return result.model_dump_json(indent=2)

    def generate_html(self, result: ScanResult) -> str:
        from redbot.remediation import get_remediation

        template = self._env.get_template("report.html.j2")
        return template.render(
            result=result,
            summary=result.summary,
            config=result.config,
            violations=result.violations,
            attack_results=result.attack_results,
            attack_plans=result.attack_plans,
            captured_traffic=result.captured_traffic,
            get_remediation=get_remediation,
        )

    def save(self, result: ScanResult, output_path: Path, fmt: str = "json") -> None:
        if fmt == "html":
            output_path.write_text(self.generate_html(result))
        else:
            output_path.write_text(self.generate_json(result))
