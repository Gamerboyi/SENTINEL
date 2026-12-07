"""Small NVD-to-LLM threat analysis prototype."""

from __future__ import annotations

import logging
import os
import ipaddress
import json
import re
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Literal, TypedDict

import httpx
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from langchain_core.language_models import BaseChatModel
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("cve_threat_pipeline")

app = FastAPI(
    title="Cybersecurity Threat Analysis Prototype",
    description=(
        "LangGraph pipelines for recent NVD CVE briefings and uploaded-log threat analysis."
    ),
    version="0.1.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

_PROGRESS_STAGES = {
    "cve": [("collector", "fetching"), ("analyzer", "analyzing"), ("report", "reporting")],
    "log": [
        ("log_parser", "parsing"),
        ("rule_detector", "detecting"),
        ("cve_cross_reference", "cross_referencing"),
        ("log_analyzer", "analyzing"),
        ("log_report", "reporting"),
    ],
}
_analysis_progress: dict[str, dict] = {}


def _set_analysis_progress(
    analysis_id: str | None,
    pipeline_name: str,
    status: str,
    current_stage: str | None,
    completed_stages: list[str],
    error: str | None = None,
) -> None:
    if not analysis_id:
        return
    _analysis_progress[analysis_id] = {
        "analysis_id": analysis_id,
        "pipeline": pipeline_name,
        "status": status,
        "current_stage": current_stage,
        "completed_stages": list(completed_stages),
        "error": error,
    }


def _invoke_with_progress(graph, initial_state: dict, pipeline_name: str, analysis_id: str | None) -> dict:
    """Stream graph node completions while preserving the endpoint's final report response."""
    stages = _PROGRESS_STAGES[pipeline_name]
    completed_stages: list[str] = []
    _set_analysis_progress(analysis_id, pipeline_name, "running", stages[0][1], completed_stages)
    final_state: dict = {}
    try:
        for update in graph.stream(initial_state, stream_mode="updates"):
            for node_name, node_state in update.items():
                final_state.update(node_state)
                stage_index = next(
                    (index for index, (name, _) in enumerate(stages) if name == node_name),
                    None,
                )
                if stage_index is None:
                    continue
                completed_stages.append(stages[stage_index][1])
                next_stage = stages[stage_index + 1][1] if stage_index + 1 < len(stages) else None
                status = "complete" if next_stage is None else "running"
                _set_analysis_progress(
                    analysis_id,
                    pipeline_name,
                    status,
                    next_stage,
                    completed_stages,
                )
    except Exception as exc:
        current_stage = next(
            (stage for node, stage in stages if stage not in completed_stages),
            None,
        )
        _set_analysis_progress(
            analysis_id,
            pipeline_name,
            "error",
            current_stage,
            completed_stages,
            str(exc),
        )
        raise
    return final_state


class ThreatAnalysis(BaseModel):
    risk_summary: str = Field(description="A plain-English summary in one or two sentences.")
    severity_classification: Literal["Low", "Medium", "High", "Critical"] = Field(
        description="The overall risk category for this CVE."
    )
    recommended_action: str = Field(description="One concise recommended defensive action.")


class BatchThreatItem(ThreatAnalysis):
    record_id: str = Field(description="The exact record ID supplied for this CVE or log finding.")


class BatchThreatAnalysis(BaseModel):
    results: list[BatchThreatItem] = Field(
        description=(
            "Exactly one structured analysis for every supplied record_id, with no omissions or extras."
        )
    )


class PipelineState(TypedDict, total=False):
    keyword: str | None
    context: str | None
    days_back: int
    total_results: int
    cves: list[dict]
    analyzed_cves: list[dict]
    report: dict


def _build_chat_models() -> list[tuple[str, BaseChatModel]]:
    """Build configured providers in priority order: Groq first, Gemini second."""
    models: list[tuple[str, BaseChatModel]] = []
    groq_key = os.getenv("GROQ_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")

    if groq_key:
        models.append(
            (
                "groq",
                ChatGroq(
                    model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
                    api_key=groq_key,
                ),
            )
        )
    if gemini_key:
        models.append(
            (
                "gemini",
                ChatGoogleGenerativeAI(
                    model=os.getenv("GEMINI_MODEL", "gemini-4-hydrogen"),
                    api_key=gemini_key,
                    vertexai=False,
                ),
            )
        )
    if not models:
        raise ValueError("Set GROQ_API_KEY and/or GEMINI_API_KEY to analyze CVEs.")
    return models


def _analysis_batch_size() -> int:
    try:
        configured_size = int(os.getenv("LLM_ANALYSIS_BATCH_SIZE", "8"))
    except ValueError:
        configured_size = 8
    return min(max(configured_size, 1), 10)


def _exception_text(exc: Exception) -> str:
    parts = [str(exc), str(getattr(exc, "code", "")), str(getattr(exc, "message", ""))]
    body = getattr(exc, "body", None)
    if body is not None:
        parts.append(json.dumps(body, default=str) if isinstance(body, (dict, list)) else str(body))
    response = getattr(exc, "response", None)
    if response is not None:
        try:
            parts.append(response.text)
        except Exception:
            pass
    return " ".join(part for part in parts if part).lower()


def _is_groq_tool_use_failure(exc: Exception) -> bool:
    diagnostic = _exception_text(exc)
    return "tool_use_failed" in diagnostic or (
        "tool choice is required" in diagnostic and "did not call a tool" in diagnostic
    )


def _validated_batch_results(response: object, expected_ids: set[str]) -> dict[str, BatchThreatItem]:
    if isinstance(response, BatchThreatAnalysis):
        entries = response.results
    elif isinstance(response, dict):
        entries = response.get("results")
    else:
        entries = getattr(response, "results", None)
    if not isinstance(entries, list):
        raise ValueError("Structured batch output did not contain a results list.")

    parsed: dict[str, BatchThreatItem] = {}
    for entry in entries:
        values = entry.model_dump() if isinstance(entry, BatchThreatItem) else entry
        if not isinstance(values, dict):
            raise ValueError("Structured batch output contained an invalid result item.")
        item = BatchThreatItem.model_validate(values)
        if item.record_id in parsed:
            raise ValueError(f"Structured batch output duplicated record {item.record_id}.")
        parsed[item.record_id] = item

    actual_ids = set(parsed)
    if actual_ids != expected_ids:
        missing = sorted(expected_ids - actual_ids)
        unexpected = sorted(actual_ids - expected_ids)
        raise ValueError(
            f"Structured batch IDs did not match input (missing={missing}, unexpected={unexpected})."
        )
    return parsed


def _invoke_analysis_batch(
    model: BaseChatModel,
    provider: str,
    messages: list[tuple[str, str]],
    expected_ids: set[str],
    *,
    tool_choice: str | None = None,
) -> dict[str, BatchThreatItem]:
    if provider == "groq" and tool_choice == "auto":
        # Use bind_tools directly so the auto setting reaches Groq's API unchanged.
        message = model.bind_tools([BatchThreatAnalysis], tool_choice="auto").invoke(messages)
        tool_calls = getattr(message, "tool_calls", [])
        matching_calls = [
            call for call in tool_calls if call.get("name") == BatchThreatAnalysis.__name__
        ]
        if len(matching_calls) != 1:
            raise ValueError("Groq's auto retry did not return exactly one batch-analysis tool call.")
        return _validated_batch_results(matching_calls[0].get("args"), expected_ids)

    response = model.with_structured_output(BatchThreatAnalysis).invoke(messages)
    return _validated_batch_results(response, expected_ids)


def _analyze_batch_with_fallback(
    models: list[tuple[str, BaseChatModel]],
    messages: list[tuple[str, str]],
    expected_ids: set[str],
    *,
    agent_name: str,
    batch_number: int,
    batch_count: int,
    batch_label: str,
    active_model_index: int,
) -> tuple[dict[str, BatchThreatItem], str, str, int]:
    provider, model = models[active_model_index]
    logger.info(
        "[%s] Batch %s/%s (%s) starting with %s; items=%s",
        agent_name,
        batch_number,
        batch_count,
        batch_label,
        provider,
        len(expected_ids),
    )

    try:
        results = _invoke_analysis_batch(model, provider, messages, expected_ids)
        return results, provider, "structured", active_model_index
    except Exception as first_error:
        if provider == "groq" and _is_groq_tool_use_failure(first_error):
            logger.warning(
                "[%s] Batch %s/%s failed with Groq tool_use_failed; retrying once with tool_choice=auto: %s",
                agent_name,
                batch_number,
                batch_count,
                first_error,
            )
            try:
                results = _invoke_analysis_batch(
                    model,
                    provider,
                    messages,
                    expected_ids,
                    tool_choice="auto",
                )
                logger.info(
                    "[%s] Batch %s/%s served by Groq via auto tool-choice retry",
                    agent_name,
                    batch_number,
                    batch_count,
                )
                return results, provider, "auto_retry", active_model_index
            except Exception as retry_error:
                logger.warning(
                    "[%s] Groq auto retry failed for batch %s/%s; trying Gemini fallback: %s",
                    agent_name,
                    batch_number,
                    batch_count,
                    retry_error,
                )
                first_error = retry_error

        if active_model_index + 1 >= len(models):
            logger.error(
                "[%s] Batch %s/%s has no fallback provider configured; %s failed: %s",
                agent_name,
                batch_number,
                batch_count,
                provider,
                first_error,
            )
            raise first_error

        fallback_index = active_model_index + 1
        fallback_provider, fallback_model = models[fallback_index]
        logger.warning(
            "[%s] Batch %s/%s failed on %s; switching this and remaining batches to %s: %s",
            agent_name,
            batch_number,
            batch_count,
            provider,
            fallback_provider,
            first_error,
        )
        try:
            results = _invoke_analysis_batch(
                fallback_model,
                fallback_provider,
                messages,
                expected_ids,
            )
        except Exception as fallback_error:
            logger.exception(
                "[%s] Batch %s/%s failed on fallback provider %s",
                agent_name,
                batch_number,
                batch_count,
                fallback_provider,
            )
            raise fallback_error from first_error
        logger.info(
            "[%s] Batch %s/%s served by %s after fallback",
            agent_name,
            batch_number,
            batch_count,
            fallback_provider,
        )
        return results, fallback_provider, "fallback", fallback_index


def _iso_nvd_time(value: datetime) -> str:
    """Format a UTC timestamp in the millisecond ISO format accepted by NVD."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _fetch_nvd_cves(
    keyword: str | None,
    days_back: int | None,
    results_per_page: int | None = None,
) -> tuple[list[dict], int]:
    """Fetch one page of recent CVEs, retrying transient NVD/network failures."""
    now = datetime.now(timezone.utc)
    page_size = results_per_page or int(os.getenv("NVD_RESULTS_PER_PAGE", "25"))
    params: dict[str, str | int] = {
        "resultsPerPage": min(max(page_size, 1), 2000),
        "startIndex": 0,
    }
    if days_back is not None:
        params["pubStartDate"] = _iso_nvd_time(now - timedelta(days=days_back))
        params["pubEndDate"] = _iso_nvd_time(now)
    if keyword:
        params["keywordSearch"] = keyword

    response: httpx.Response | None = None
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.getenv("NVD_API_KEY") else None
    for attempt in range(3):
        try:
            response = httpx.get(NVD_API_URL, params=params, headers=headers, timeout=30.0)
            if response.status_code == 429 or response.status_code >= 500:
                if attempt < 2:
                    delay = 2**attempt
                    logger.warning("NVD returned HTTP %s; retrying in %ss", response.status_code, delay)
                    time.sleep(delay)
                    continue
            response.raise_for_status()
            break
        except httpx.RequestError as exc:
            if attempt == 2:
                raise RuntimeError(f"Could not reach the NVD API: {exc}") from exc
            delay = 2**attempt
            logger.warning("NVD request failed; retrying in %ss: %s", delay, exc)
            time.sleep(delay)

    if response is None:
        raise RuntimeError("NVD did not return a response.")
    response.raise_for_status()
    payload = response.json()
    vulnerabilities = payload.get("vulnerabilities", [])
    cves = [_normalize_cve(item.get("cve", {})) for item in vulnerabilities]
    return cves, int(payload.get("totalResults", len(cves)))


def _normalize_cve(cve: dict) -> dict:
    descriptions = cve.get("descriptions", [])
    description = next(
        (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "No description supplied.",
    )

    cvss_score = None
    cvss_severity = None
    metrics = cve.get("metrics", {})
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            cvss_score = cvss_data.get("baseScore")
            cvss_severity = cvss_data.get("baseSeverity") or entries[0].get("baseSeverity")
            break

    return {
        "cve_id": cve.get("id", "Unknown"),
        "description": description,
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "published_at": cve.get("published"),
    }


def collector_agent(state: PipelineState) -> dict:
    logger.info("[Collector Agent] Fetching CVEs published in the last %s days", state["days_back"])
    if state.get("keyword"):
        logger.info("[Collector Agent] Applying keyword filter: %s", state["keyword"])
    cves, total_results = _fetch_nvd_cves(state.get("keyword"), state["days_back"])
    logger.info(
        "[Collector Agent] Normalized %s CVEs (NVD reports %s matching records)",
        len(cves),
        total_results,
    )
    return {"cves": cves, "total_results": total_results}


def analyzer_agent(state: PipelineState) -> dict:
    cves = state.get("cves", [])
    if not cves:
        logger.info("[Analyzer Agent] No CVEs to analyze")
        return {"analyzed_cves": []}

    models = _build_chat_models()
    batch_size = _analysis_batch_size()
    batch_count = (len(cves) + batch_size - 1) // batch_size
    logger.info(
        "[Analyzer Agent] Analyzing %s CVEs in batches of %s with provider order: %s",
        len(cves),
        batch_size,
        " -> ".join(provider for provider, _ in models),
    )
    active_model_index = 0
    analyzed_cves = []

    for batch_number, start in enumerate(range(0, len(cves), batch_size), start=1):
        batch = cves[start : start + batch_size]
        batch_records = [
            {
                "record_id": cve["cve_id"],
                "cve_id": cve["cve_id"],
                "description": cve["description"],
                "cvss_score": cve["cvss_score"],
                "cvss_severity": cve["cvss_severity"],
                "published_at": cve["published_at"],
            }
            for cve in batch
        ]
        record_ids = {record["record_id"] for record in batch_records}
        system_prompt = (
            "You are a cybersecurity analyst. Analyze every supplied NVD CVE record. "
            "Base assessments on the provided description and CVSS data. "
            "The response MUST be made by calling the BatchThreatAnalysis tool defined by the schema. "
            "Call it exactly once, include exactly one result for every record_id, copy each ID exactly, "
            "and never answer in prose, code fences, or any text outside that tool call. "
            "Use plain English, one of Low/Medium/High/Critical, and one practical defensive action per CVE."
        )
        context = state.get("context")
        if context:
            system_prompt += (
                f" Additional context from the user about their environment: {context}. "
                "Factor this into your severity classification and recommended next steps."
            )
        messages = [
            ("system", system_prompt),
            (
                "human",
                "Return structured analyses for this batch. Every record_id must appear exactly once.\n"
                f"Records:\n{json.dumps(batch_records, ensure_ascii=False, indent=2)}",
            ),
        ]
        results, provider, path, active_model_index = _analyze_batch_with_fallback(
            models,
            messages,
            record_ids,
            agent_name="Analyzer Agent",
            batch_number=batch_number,
            batch_count=batch_count,
            batch_label=", ".join(sorted(record_ids)),
            active_model_index=active_model_index,
        )
        logger.info(
            "[Analyzer Agent] Batch %s/%s final path: provider=%s mode=%s records=%s",
            batch_number,
            batch_count,
            provider,
            path,
            ", ".join(sorted(record_ids)),
        )
        for cve in batch:
            result = results[cve["cve_id"]]
            analyzed_cves.append(
                {
                    **cve,
                    "risk_summary": result.risk_summary,
                    "severity_classification": result.severity_classification,
                    "recommended_action": result.recommended_action,
                    "analysis_provider": provider,
                }
            )

    logger.info("[Analyzer Agent] Finished analyzing %s CVEs", len(analyzed_cves))
    return {"analyzed_cves": analyzed_cves}


def report_agent(state: PipelineState) -> dict:
    analyzed_cves = state.get("analyzed_cves", [])
    logger.info("[Report Agent] Building the JSON report and Markdown summary")
    severity_counts = {severity: 0 for severity in SEVERITY_LEVELS}
    for cve in analyzed_cves:
        severity_counts[cve["severity_classification"]] += 1

    lines = [
        "# CVE Threat Analysis",
        "",
        f"- Generated: {datetime.now(timezone.utc).isoformat()}",
        f"- Published within last: {state['days_back']} days",
        f"- Keyword: {state.get('keyword') or 'none'}",
        f"- CVEs analyzed: {len(analyzed_cves)} from {state.get('total_results', 0)} total NVD matches (first page only)",
        "",
        "## Severity counts",
        "",
    ]
    context = state.get("context")
    if context:
        lines.insert(6, f"- Additional context: {context}")
    lines.extend(f"- {severity}: {severity_counts[severity]}" for severity in SEVERITY_LEVELS)
    lines.extend(["", "## Findings", ""])

    for cve in analyzed_cves:
        score = cve["cvss_score"] if cve["cvss_score"] is not None else "Not available"
        lines.extend(
            [
                f"### {cve['cve_id']} — {cve['severity_classification']}",
                "",
                f"- Published: {cve['published_at'] or 'Unknown'}",
                f"- CVSS score: {score}",
                f"- Risk summary: {cve['risk_summary']}",
                f"- Recommended action: {cve['recommended_action']}",
                "",
            ]
        )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": NVD_API_URL,
        "query": {"keyword": state.get("keyword"), "days_back": state["days_back"]},
        "total_matching_cves": state.get("total_results", len(analyzed_cves)),
        "cves_returned_and_analyzed": len(analyzed_cves),
        "severity_counts": severity_counts,
        "llm_providers_used": sorted({cve["analysis_provider"] for cve in analyzed_cves}),
        "cves": analyzed_cves,
        "markdown_summary": "\n".join(lines),
    }
    if context:
        report["context"] = context
    logger.info("[Report Agent] Report complete")
    return {"report": report}


def build_pipeline():
    graph = StateGraph(PipelineState)
    graph.add_node("collector", collector_agent)
    graph.add_node("analyzer", analyzer_agent)
    graph.add_node("report", report_agent)
    graph.add_edge(START, "collector")
    graph.add_edge("collector", "analyzer")
    graph.add_edge("analyzer", "report")
    graph.add_edge("report", END)
    return graph.compile()


pipeline = build_pipeline()


@app.post("/analyze/cve-threats")
def analyze_cve_threats(
    keyword: str | None = None,
    days_back: int = 7,
    context: str | None = None,
    analysis_id: str | None = Header(default=None, alias="X-Analysis-ID"),
) -> dict:
    """Fetch, analyze, and report recent CVEs from the public NVD API."""
    if not 1 <= days_back <= 120:
        raise HTTPException(status_code=400, detail="NVD date filters support 1 to 120 days.")
    context = context.strip() if context and context.strip() else None
    try:
        result = _invoke_with_progress(
            pipeline,
            {"keyword": keyword, "days_back": days_back, "context": context},
            "cve",
            analysis_id,
        )
        return result["report"]
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except (httpx.HTTPError, RuntimeError) as exc:
        logger.exception("Pipeline could not retrieve NVD data")
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Pipeline failed during LLM analysis or reporting")
        raise HTTPException(status_code=502, detail=f"Pipeline failed: {exc}") from exc


# ------------------------- Log-analysis pipeline -------------------------

APACHE_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) \S+(?:\s+"[^"]*")?(?:\s+"[^"]*")?.*$'
)
SYSLOG_TIMESTAMP_RE = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
IP_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:.)])"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
AUTH_FAILURE_RE = re.compile(
    r"failed password|authentication failure|auth(?:entication)? failed|invalid user|login failed|failed login",
    re.IGNORECASE,
)
AUTH_SUCCESS_RE = re.compile(r"accepted (?:password|publickey|keyboard-interactive)", re.IGNORECASE)
SOFTWARE_VERSION_CONTEXT_RE = re.compile(
    r"\b(?:banner|server)\s*[:=]\s*"
    r'(?:"(?P<quoted_value>[^\"]*)"|\'(?P<single_value>[^\']*)\'|(?P<token_value>[^\s,;]+))'
    r"|\buser[-_ ]agent\s*[:=]\s*"
    r'(?:"(?P<ua_quoted_value>[^\"]*)"|\'(?P<ua_single_value>[^\']*)\'|(?P<ua_value>[^\r\n,]+))',
    re.IGNORECASE,
)
SOFTWARE_VERSION_RE = re.compile(
    r"\b(?P<product>[A-Za-z][A-Za-z0-9_.+-]{1,39})[/_]"
    r"(?P<version>\d+(?:\.\d+){0,4}[A-Za-z]?(?:[-+][A-Za-z0-9.]+)?)\b"
)
MONTH_ABBREVIATIONS = {
    "jan", "feb", "mar", "apr", "may", "jun",
    "jul", "aug", "sep", "oct", "nov", "dec",
}
NON_SOFTWARE_VERSION_NAMES = {"http", "https", "tls", "ssh2", "ftp", "smtp", "dns", "rtsp"}
INJECTION_PATTERNS = {
    "SQL injection": re.compile(
        r"(?:'\s*(?:or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|"
        r"\bunion(?:\s|%20)+(?:all(?:\s|%20)+)?select\b|"
        r"%27(?:\s|%20)*(?:or|and)(?:\s|%20)*(?:1|%31)(?:\s|%20)*=(?:\s|%20)*(?:1|%31)|"
        r"\bsleep\s*\()",
        re.IGNORECASE,
    ),
    "Cross-site scripting": re.compile(
        r"<\s*script\b|%3c(?:\s|%20)*script|javascript\s*:|\bonerror\s*=", re.IGNORECASE
    ),
    "Path traversal": re.compile(
        r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c)|\.\.%2f|\.\.%5c)", re.IGNORECASE
    ),
}
EOL_BASELINES = {
    "apache": (2, 4, 50),
    "httpd": (2, 4, 50),
    "nginx": (1, 20, 0),
    "openssh": (8, 0, 0),
    "openssl": (1, 1, 1),
    "php": (8, 1, 0),
    "python": (3, 10, 0),
    "wordpress": (6, 0, 0),
}


class LogPipelineState(TypedDict, total=False):
    filename: str
    content: str
    context: str | None
    detected_format: str
    line_count: int
    parsed_entries: list[dict]
    software_versions: list[dict]
    findings: list[dict]
    report: dict


def _parse_log_timestamp(raw_line: str) -> tuple[str | None, float | None]:
    apache_timestamp = re.search(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]", raw_line)
    if apache_timestamp:
        raw = apache_timestamp.group(1)
        try:
            parsed = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
            return raw, parsed.timestamp()
        except ValueError:
            return raw, None

    iso_timestamp = ISO_TIMESTAMP_RE.search(raw_line)
    if iso_timestamp:
        raw = iso_timestamp.group(0)
        normalized = raw.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return raw, parsed.timestamp()
        except ValueError:
            return raw, None

    syslog_timestamp = SYSLOG_TIMESTAMP_RE.search(raw_line)
    if syslog_timestamp:
        raw = syslog_timestamp.group("timestamp")
        try:
            parsed = datetime.strptime(f"{datetime.now(timezone.utc).year} {raw}", "%Y %b %d %H:%M:%S")
            parsed = parsed.replace(tzinfo=timezone.utc)
            return raw, parsed.timestamp()
        except ValueError:
            return raw, None
    return None, None


def _extract_ips(text: str) -> list[str]:
    ips = []
    for candidate in IP_CANDIDATE_RE.findall(text):
        try:
            canonical = str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
        if canonical not in ips:
            ips.append(canonical)
    return ips


def _extract_software_versions(raw_line: str, line_number: int) -> list[dict]:
    extracted = []
    version_contexts = [
        value
        for context_match in SOFTWARE_VERSION_CONTEXT_RE.finditer(raw_line)
        for value in context_match.groupdict().values()
        if value
    ]

    # In combined Apache/Nginx access logs, the third quoted field is the User-Agent.
    if APACHE_ACCESS_RE.match(raw_line):
        quoted_fields = re.findall(r'"([^\"]*)"', raw_line)
        if len(quoted_fields) >= 3:
            version_contexts.append(quoted_fields[-1])

    # SSH daemon messages are a known place for OpenSSH version/banner text.
    sshd_message = re.search(r"\bsshd(?:\[\d+\])?:\s*(.*)$", raw_line, re.IGNORECASE)
    if sshd_message:
        version_contexts.append(sshd_message.group(1))

    for context in version_contexts:
        for match in SOFTWARE_VERSION_RE.finditer(context):
            product = match.group("product").rstrip("._+-")
            if product.lower() in NON_SOFTWARE_VERSION_NAMES | MONTH_ABBREVIATIONS:
                continue
            version = match.group("version").rstrip(".-+")
            extracted.append(
                {
                    "product": product,
                    "version": version,
                    "display": f"{product}/{version}",
                    "line_number": line_number,
                }
            )
    return extracted


def _parse_log_entry(raw_line: str, line_number: int) -> dict:
    access_match = APACHE_ACCESS_RE.match(raw_line)
    timestamp, timestamp_epoch = _parse_log_timestamp(raw_line)
    ips = _extract_ips(raw_line)
    status = None
    result = "unknown"

    if access_match:
        status = access_match.group("status")
        request = access_match.group("request")
        timestamp = access_match.group("timestamp")
        result = "failed" if status in {"401", "403"} else "success" if status.startswith("2") else "other"
    else:
        sshd_message = re.search(r"sshd(?:\[\d+\])?:\s*(.*)$", raw_line, re.IGNORECASE)
        request = sshd_message.group(1) if sshd_message else raw_line.strip()
        if AUTH_FAILURE_RE.search(raw_line):
            status = "failed_auth"
            result = "failed"
        elif AUTH_SUCCESS_RE.search(raw_line):
            status = "accepted_auth"
            result = "success"
        else:
            status_match = re.search(r"\b(\d{3})\b", raw_line)
            if status_match:
                status = status_match.group(1)
                result = "failed" if status in {"401", "403"} else "other"

    return {
        "line_number": line_number,
        "raw_line": raw_line,
        "timestamp": timestamp,
        "timestamp_epoch": timestamp_epoch,
        "source_ip": ips[0] if ips else None,
        "source_ips": ips,
        "request": request,
        "status": status,
        "result": result,
        "software_versions": _extract_software_versions(raw_line, line_number),
    }


def log_parser_agent(state: LogPipelineState) -> dict:
    lines = [
        (line_number, line)
        for line_number, line in enumerate(state["content"].splitlines(), start=1)
        if line.strip()
    ]
    access_count = sum(1 for _, line in lines if APACHE_ACCESS_RE.match(line))
    ssh_count = sum(
        1 for _, line in lines if AUTH_FAILURE_RE.search(line) or AUTH_SUCCESS_RE.search(line)
    )
    if access_count and ssh_count:
        detected_format = "mixed_access_and_auth_ssh"
    elif access_count:
        detected_format = "apache_nginx_access"
    elif ssh_count:
        detected_format = "auth_ssh"
    else:
        detected_format = "generic_text"

    parsed_entries = [_parse_log_entry(line, line_number) for line_number, line in lines]
    software_versions = []
    software_by_key = {}
    for entry in parsed_entries:
        for software in entry["software_versions"]:
            key = (software["product"].lower(), software["version"].lower())
            target = software_by_key.get(key)
            if target is None:
                target = {**software, "line_numbers": [], "evidence_lines": []}
                software_by_key[key] = target
                software_versions.append(target)
            target["line_numbers"].append(entry["line_number"])
            target["evidence_lines"].append(entry["raw_line"])

    logger.info(
        "[Log Parser Agent] Detected %s; parsed %s lines and extracted %s software/version strings",
        detected_format,
        len(parsed_entries),
        len(software_versions),
    )
    return {
        "detected_format": detected_format,
        "line_count": len(parsed_entries),
        "parsed_entries": parsed_entries,
        "software_versions": software_versions,
    }


def _new_log_finding(
    finding_type: str,
    title: str,
    details: str,
    line_numbers: list[int],
    evidence_lines: list[str],
    affected_ips: list[str] | None = None,
    **extra: object,
) -> dict:
    return {
        "finding_id": "",
        "type": finding_type,
        "title": title,
        "details": details,
        "affected_ips": sorted(set(affected_ips or [])),
        "line_numbers": sorted(set(line_numbers)),
        "evidence_lines": list(dict.fromkeys(evidence_lines)),
        **extra,
    }


def _is_below_eol_baseline(product: str, version: str) -> tuple[bool, str | None]:
    product_key = product.lower().replace(" ", "")
    cutoff = EOL_BASELINES.get(product_key)
    if cutoff is None:
        return False, None
    numeric = re.match(r"\d+(?:\.\d+)*", version)
    if not numeric:
        return False, None
    actual_parts = [int(part) for part in numeric.group(0).split(".")]
    padded_actual = tuple((actual_parts + [0] * len(cutoff))[: len(cutoff)])
    return padded_actual < cutoff, ".".join(str(part) for part in cutoff)


def rule_detector_agent(state: LogPipelineState) -> dict:
    entries = state.get("parsed_entries", [])
    findings = []
    threshold = int(os.getenv("LOG_BRUTE_FORCE_THRESHOLD", "5"))
    window_seconds = int(os.getenv("LOG_BRUTE_FORCE_WINDOW_SECONDS", "60"))
    logger.info(
        "[Rule-Based Detector Agent] Checking %s entries (threshold=%s failures/%ss)",
        len(entries),
        threshold,
        window_seconds,
    )

    failed_by_ip: dict[str, list[dict]] = defaultdict(list)
    for entry in entries:
        is_auth_failure = entry["status"] == "failed_auth"
        is_http_failure = entry["status"] in {"401", "403"}
        if not (is_auth_failure or is_http_failure) or entry["timestamp_epoch"] is None:
            continue
        if entry["source_ip"]:
            failed_by_ip[entry["source_ip"]].append(entry)

    for source_ip, failed_entries in failed_by_ip.items():
        ordered = sorted(failed_entries, key=lambda item: item["timestamp_epoch"])
        left = 0
        for right, current in enumerate(ordered):
            while current["timestamp_epoch"] - ordered[left]["timestamp_epoch"] > window_seconds:
                left += 1
            window = ordered[left : right + 1]
            if len(window) >= threshold:
                findings.append(
                    _new_log_finding(
                        "brute_force",
                        "Repeated failed authentication",
                        f"{len(window)} failed authentication/HTTP 401/403 events from {source_ip} within {window_seconds} seconds (threshold {threshold}).",
                        [item["line_number"] for item in window],
                        [item["raw_line"] for item in window],
                        [source_ip],
                        event_count=len(window),
                        window_seconds=window_seconds,
                    )
                )
                break

    for entry in entries:
        matched_patterns = [
            label for label, pattern in INJECTION_PATTERNS.items() if pattern.search(entry["raw_line"])
        ]
        if matched_patterns:
            findings.append(
                _new_log_finding(
                    "injection_attempt",
                    "Suspicious request pattern",
                    "The line contains patterns commonly associated with " + ", ".join(matched_patterns) + ".",
                    [entry["line_number"]],
                    [entry["raw_line"]],
                    entry["source_ips"],
                    matched_patterns=matched_patterns,
                    request=entry["request"],
                )
            )

    for software in state.get("software_versions", []):
        is_old, baseline = _is_below_eol_baseline(software["product"], software["version"])
        if is_old:
            findings.append(
                _new_log_finding(
                    "outdated_software",
                    f"Software version below prototype baseline: {software['display']}",
                    f"The local heuristic flags this version as older than the prototype baseline {baseline} for {software['product']}; this is a version-age hint, not a live EOL lookup.",
                    software["line_numbers"],
                    software["evidence_lines"],
                    software=software["display"],
                    baseline=baseline,
                )
            )

    for index, finding in enumerate(findings, start=1):
        finding["finding_id"] = f"LOG-{index:04d}"
    logger.info("[Rule-Based Detector Agent] Produced %s deterministic findings", len(findings))
    return {"findings": findings}


def log_cve_cross_reference_agent(state: LogPipelineState) -> dict:
    findings = list(state.get("findings", []))
    software_versions = state.get("software_versions", [])
    logger.info("[CVE Cross-Reference Agent] Checking %s distinct software/version strings", len(software_versions))
    last_lookup_time = None
    api_key_configured = bool(os.getenv("NVD_API_KEY"))
    request_delay = float(os.getenv("NVD_LOOKUP_DELAY_SECONDS", "6"))

    for software in software_versions:
        if last_lookup_time is not None and not api_key_configured:
            remaining = request_delay - (time.monotonic() - last_lookup_time)
            if remaining > 0:
                logger.info("[CVE Cross-Reference Agent] Waiting %.1fs for the public NVD request window", remaining)
                time.sleep(remaining)
        keyword = f"{software['product']} {software['version']}"
        logger.info("[CVE Cross-Reference Agent] Querying NVD for %s", software["display"])
        matches, total_matches = _fetch_nvd_cves(keyword=keyword, days_back=None, results_per_page=5)
        last_lookup_time = time.monotonic()
        if not matches:
            continue

        findings.append(
            _new_log_finding(
                "known_vulnerability",
                f"NVD CVEs match {software['display']}",
                f"NVD returned {total_matches} matching records for the software/version keyword search; showing up to {len(matches)} in this prototype report.",
                software["line_numbers"],
                software["evidence_lines"],
                nvd_cves=matches,
                nvd_total_matches=total_matches,
                software=software["display"],
            )
        )

    # Assign IDs after cross-reference findings are merged into the full set.
    for index, finding in enumerate(findings, start=1):
        finding["finding_id"] = f"LOG-{index:04d}"
    logger.info("[CVE Cross-Reference Agent] Findings after NVD merge: %s", len(findings))
    return {"findings": findings}


def log_analyzer_agent(state: LogPipelineState) -> dict:
    findings = state.get("findings", [])
    if not findings:
        logger.info("[Log Analyzer Agent] No findings to analyze")
        return {"findings": []}

    models = _build_chat_models()
    batch_size = _analysis_batch_size()
    batch_count = (len(findings) + batch_size - 1) // batch_size
    logger.info(
        "[Log Analyzer Agent] Analyzing %s findings in batches of %s with provider order: %s",
        len(findings),
        batch_size,
        " -> ".join(provider for provider, _ in models),
    )
    active_model_index = 0
    analyzed_findings = []
    for batch_number, start in enumerate(range(0, len(findings), batch_size), start=1):
        batch = findings[start : start + batch_size]
        batch_records = [
            {
                "record_id": finding["finding_id"],
                "type": finding["type"],
                "title": finding["title"],
                "details": finding["details"],
                "affected_ips": finding["affected_ips"],
                "line_numbers": finding["line_numbers"],
                "evidence_lines": finding["evidence_lines"],
                "nvd_cves": finding.get("nvd_cves", []),
            }
            for finding in batch
        ]
        record_ids = {record["record_id"] for record in batch_records}
        system_prompt = (
            "You are a cybersecurity analyst reviewing findings from a local log scan. "
            "Explain each risk in plain English, assign Low, Medium, High, or Critical severity, "
            "and give concrete defensive next steps. Use supplied NVD CVE descriptions when available. "
            "The response MUST be made by calling the BatchThreatAnalysis tool defined by the schema. "
            "Call it exactly once, include exactly one result for every record_id, copy each ID exactly, "
            "and never answer in prose, code fences, or any text outside that tool call."
        )
        context = state.get("context")
        if context:
            system_prompt += (
                f" Additional context from the user about their environment: {context}. "
                "Factor this into your severity classification and recommended next steps."
            )
        messages = [
            ("system", system_prompt),
            (
                "human",
                "Return structured analyses for this batch. Every record_id must appear exactly once.\n"
                f"Findings:\n{json.dumps(batch_records, ensure_ascii=False, indent=2)}",
            ),
        ]
        results, provider, path, active_model_index = _analyze_batch_with_fallback(
            models,
            messages,
            record_ids,
            agent_name="Log Analyzer Agent",
            batch_number=batch_number,
            batch_count=batch_count,
            batch_label=", ".join(sorted(record_ids)),
            active_model_index=active_model_index,
        )
        logger.info(
            "[Log Analyzer Agent] Batch %s/%s final path: provider=%s mode=%s records=%s",
            batch_number,
            batch_count,
            provider,
            path,
            ", ".join(sorted(record_ids)),
        )
        for finding in batch:
            result = results[finding["finding_id"]]
            analyzed_findings.append(
                {
                    **finding,
                    "risk_explanation": result.risk_summary,
                    "severity_classification": result.severity_classification,
                    "recommended_next_steps": result.recommended_action,
                    "analysis_provider": provider,
                }
            )
    logger.info("[Log Analyzer Agent] Finished analyzing %s findings", len(analyzed_findings))
    return {"findings": analyzed_findings}


def log_report_agent(state: LogPipelineState) -> dict:
    findings = state.get("findings", [])
    logger.info("[Log Report Agent] Building JSON report and Markdown summary")
    severity_counts = {severity: 0 for severity in SEVERITY_LEVELS}
    for finding in findings:
        severity_counts[finding["severity_classification"]] += 1

    lines = [
        "# Log Threat Analysis",
        "",
        f"- Generated: {datetime.now(timezone.utc).isoformat()}",
        f"- File: {state.get('filename', 'uploaded.log')}",
        f"- Detected format: {state.get('detected_format', 'unknown')}",
        f"- Log lines parsed: {state.get('line_count', 0)}",
        f"- Findings: {len(findings)}",
        "",
        "## Severity counts",
        "",
    ]
    context = state.get("context")
    if context:
        lines.insert(7, f"- Additional context: {context}")
    lines.extend(f"- {severity}: {severity_counts[severity]}" for severity in SEVERITY_LEVELS)
    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No suspicious patterns or matching NVD CVEs were found by this prototype scan.")

    for finding in findings:
        lines.extend(
            [
                f"### {finding['finding_id']} — {finding['title']} ({finding['severity_classification']})",
                "",
                f"- Type: {finding['type']}",
                f"- Affected IPs: {', '.join(finding['affected_ips']) or 'None extracted'}",
                f"- Line numbers: {', '.join(str(number) for number in finding['line_numbers']) or 'None'}",
                f"- Risk: {finding['risk_explanation']}",
                f"- Recommended next steps: {finding['recommended_next_steps']}",
            ]
        )
        if finding.get("nvd_cves"):
            cve_labels = [item["cve_id"] for item in finding["nvd_cves"]]
            lines.append(f"- NVD CVEs: {', '.join(cve_labels)}")
        lines.extend(["", "Evidence:", ""])
        lines.extend(f"> {evidence}" for evidence in finding["evidence_lines"])
        lines.append("")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "uploaded log file",
        "filename": state.get("filename", "uploaded.log"),
        "detected_format": state.get("detected_format", "unknown"),
        "log_lines_parsed": state.get("line_count", 0),
        "parsed_entries": [
            {key: value for key, value in entry.items() if key != "timestamp_epoch"}
            for entry in state.get("parsed_entries", [])
        ],
        "software_versions": state.get("software_versions", []),
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "llm_providers_used": sorted({finding["analysis_provider"] for finding in findings}),
        "findings": findings,
        "markdown_summary": "\n".join(lines),
    }
    if context:
        report["context"] = context
    logger.info("[Log Report Agent] Report complete")
    return {"report": report}


def build_log_pipeline():
    graph = StateGraph(LogPipelineState)
    graph.add_node("log_parser", log_parser_agent)
    graph.add_node("rule_detector", rule_detector_agent)
    graph.add_node("cve_cross_reference", log_cve_cross_reference_agent)
    graph.add_node("log_analyzer", log_analyzer_agent)
    graph.add_node("log_report", log_report_agent)
    graph.add_edge(START, "log_parser")
    graph.add_edge("log_parser", "rule_detector")
    graph.add_edge("rule_detector", "cve_cross_reference")
    graph.add_edge("cve_cross_reference", "log_analyzer")
    graph.add_edge("log_analyzer", "log_report")
    graph.add_edge("log_report", END)
    return graph.compile()


log_pipeline = build_log_pipeline()


@app.post("/analyze/log-upload")
def analyze_log_upload(
    file: UploadFile | None = File(default=None),
    log_text: str | None = Form(default=None),
    context: str | None = Form(default=None),
    analysis_id: str | None = Header(default=None, alias="X-Analysis-ID"),
) -> dict:
    """Parse a text log, detect suspicious activity, and cross-reference NVD CVEs."""
    if file is not None:
        raw_bytes = file.file.read()
        if not raw_bytes or not raw_bytes.strip():
            raise HTTPException(status_code=400, detail="Upload a non-empty plain-text log file.")
        if b"\x00" in raw_bytes:
            raise HTTPException(status_code=400, detail="The uploaded file does not look like plain text.")
        content = raw_bytes.decode("utf-8", errors="replace")
        filename = file.filename or "uploaded.log"
        input_size = len(raw_bytes)
    elif log_text is not None:
        if not log_text.strip():
            raise HTTPException(status_code=400, detail="Paste non-empty plain-text log content.")
        if "\x00" in log_text:
            raise HTTPException(status_code=400, detail="The pasted content does not look like plain text.")
        content = log_text
        filename = "pasted_log.txt"
        input_size = len(log_text.encode("utf-8"))
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either a log file or the log_text form field.",
        )

    if not content.strip():
        raise HTTPException(status_code=400, detail="Upload or paste a non-empty plain-text log.")
    context = context.strip() if context and context.strip() else None
    logger.info("[Log Upload] Received %s (%s bytes)", filename, input_size)
    try:
        result = _invoke_with_progress(
            log_pipeline,
            {"filename": filename, "content": content, "context": context},
            "log",
            analysis_id,
        )
        return result["report"]
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except (httpx.HTTPError, RuntimeError) as exc:
        logger.exception("Log pipeline could not retrieve NVD data")
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Log pipeline failed during analysis or reporting")
        raise HTTPException(status_code=502, detail=f"Log pipeline failed: {exc}") from exc


@app.get("/analyze/progress/{analysis_id}")
def get_analysis_progress(analysis_id: str) -> dict:
    """Expose completed LangGraph stages for the frontend's live progress view."""
    progress = _analysis_progress.get(analysis_id)
    if progress is None:
        raise HTTPException(status_code=404, detail="No progress is available for this analysis yet.")
    return progress
