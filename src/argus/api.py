"""Optional FastAPI interface over the same analysis pipeline."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from argus import __version__
from argus.config import load_config
from argus.pipeline import analyze_lines
from argus.rules import load_rules


class AnalyzeRequest(BaseModel):
    log: str = Field(min_length=1)
    log_type: Literal["auto", "web", "auth"] = "auto"
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "low"


def create_app() -> FastAPI:
    app = FastAPI(title="Argus", version=__version__)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/v1/rules")
    def list_rules() -> dict[str, Any]:
        rules = load_rules()
        return {
            "event_rules": [
                {
                    "id": rule.rule_id,
                    "title": rule.title,
                    "log_type": rule.log_type,
                    "severity": rule.severity,
                    "mitre": rule.mitre,
                }
                for rule in rules.event_rules
            ],
            "correlation_rules": [
                {
                    "id": rule.rule_id,
                    "title": rule.title,
                    "log_type": rule.log_type,
                    "severity": rule.severity,
                    "mitre": rule.mitre,
                }
                for rule in rules.correlation_rules
            ],
        }

    @app.post("/v1/analyze")
    def analyze(payload: AnalyzeRequest) -> dict[str, Any]:
        lines = payload.log.splitlines()
        if not any(line.strip() for line in lines):
            raise HTTPException(status_code=400, detail="log is empty")
        result = analyze_lines(lines, log_type=payload.log_type, config=load_config())
        if result.events and all(not event.parsed for event in result.events):
            raise HTTPException(status_code=400, detail="no parseable log lines found")
        body = result.to_dict()
        body["min_severity"] = payload.min_severity
        return body

    return app
