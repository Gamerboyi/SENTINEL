# How the prototype works

- **1. Start the web app.** `uvicorn main:app --reload` starts FastAPI on your computer. The app exposes `POST /analyze/cve-threats` and accepts an optional `keyword` and `days_back` query parameter.
- **2. Configure the language models.** Set `GROQ_API_KEY` for the primary model, `GEMINI_API_KEY` for the backup, or both. The defaults are Groq `openai/gpt-oss-120b` and Gemini `gemini-4-hydrogen`; optional `GROQ_MODEL` and `GEMINI_MODEL` environment variables let you override them.
- **3. LangGraph begins the pipeline.** The graph has three connected nodes: `collector` → `analyzer` → `report`. LangGraph passes a shared in-memory state from one node to the next; nothing is saved to a database or vector store.
- **4. Collector Agent requests real CVE records.** It calls the NVD CVE 2.0 API with a published-date window (the last seven days by default) and adds `keywordSearch` when a keyword was supplied. It retries a few times for temporary network errors, HTTP 429, and server errors.
- **5. Collector Agent normalizes each CVE.** It keeps the CVE ID, English description, published timestamp, and the first available CVSS score and severity from NVD's CVSS v4.0, v3.1, v3.0, or v2 metrics.
- **6. Analyzer Agent calls the selected LLM once per returned CVE.** It sends the normalized NVD facts to Groq first through LangChain. If a Groq call fails, the analyzer switches to Gemini for that CVE and the remaining ones. Structured output gives each CVE a plain-English risk summary, a `Low`/`Medium`/`High`/`Critical` classification, and one recommended defensive action.
- **7. Report Agent combines the results.** It counts the model's severity labels and builds one JSON object containing the query, CVE details, analysis, totals, and a readable Markdown summary.
- **8. FastAPI returns the report.** The endpoint sends that JSON object to the caller. Console logs identify each agent step and show analyzer progress as CVEs are processed.

Both analysis endpoints accept optional environment context. The analyzer appends non-empty context to its prompt, and each JSON response and Markdown summary includes the provided value.

## Log-upload pipeline

- **1. Provide a text log.** `POST /analyze/log-upload` accepts a multipart upload in the `file` field or pasted content in the `log_text` field. Both inputs enter the same parser and analysis pipeline. A short ready-to-use sample is in `sample_security.log`.
- **2. Log Parser Agent detects the format.** It checks for Apache/Nginx access-log structure and auth/SSH messages. If neither pattern is present, it treats lines as generic text. It still extracts recognizable timestamps, IP addresses, requests/actions, status/results, and common product/version strings.
- **3. Rule-Based Detector Agent scans without an LLM.** It groups timestamped failed auth events and HTTP 401/403 results by source IP. Five events from one IP within 60 seconds trigger a brute-force finding by default; `LOG_BRUTE_FORCE_THRESHOLD` and `LOG_BRUTE_FORCE_WINDOW_SECONDS` change those settings. It also flags common SQL injection, XSS, and path-traversal patterns, plus versions below a short local baseline list.
- **4. CVE Cross-Reference Agent searches NVD.** For each distinct extracted software/version, it reuses the existing NVD fetch-and-normalize function with a keyword query and no published-date window. It merges returned CVEs into known-vulnerability findings. The prototype requests at most five matching CVEs for each version.
- **5. Log Analyzer Agent explains findings.** It uses the same `ThreatAnalysis` output and Groq-first/Gemini-fallback model setup as the CVE flow. Each finding receives a plain-English risk explanation, a severity label, and concrete next steps. If no findings exist, this step makes no LLM calls.
- **6. Log Report Agent builds the response.** It returns JSON with the detected format, parsed entries, extracted software versions, severity counts, findings, raw evidence, and a readable Markdown summary.
- **7. Check the sample output.** The included log has five 401/403 login failures from one IP within 60 seconds, one URL-encoded SQL injection attempt, and an Apache `2.4.49` banner to exercise the local version heuristic and NVD lookup.

NVD requests without an API key are spaced six seconds apart by default during software-version lookups. The delay can be changed with `NVD_LOOKUP_DELAY_SECONDS`; an optional `NVD_API_KEY` can also be configured.

## Reading the response

- `total_matching_cves` is the total NVD says match the query window and optional keyword.
- `cves_returned_and_analyzed` is how many records were in the requested first page and actually passed to the analyzer.
- `severity_counts` counts the LLM's classifications, which can differ from the CVSS severity supplied by NVD.
- `cves` contains both the source CVSS facts and the generated analysis for each record, including `analysis_provider`.
- `markdown_summary` is a ready-to-read version of the report embedded in the JSON response.
