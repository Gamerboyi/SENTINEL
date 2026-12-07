# CVE Threat Analysis Prototype

A small FastAPI application that fetches recent CVEs from the real NVD CVE API, analyzes each returned item with Groq first and Gemini as a fallback through LangChain, and returns a JSON report with a Markdown summary. LangGraph runs the collector, analyzer, and report nodes in order.

It also accepts a plain-text log upload at `POST /analyze/log-upload`. This additive endpoint uses a separate five-node LangGraph pipeline for parsing, deterministic detection, NVD cross-reference, LLM analysis, and reporting.

## Requirements

- Python 3.11 or newer
- A Groq API key, a Gemini API key, or both

## Setup

From this folder, create and activate a virtual environment, then install dependencies:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Set one or both API keys in the same PowerShell session. The app prefers Groq and switches to Gemini if a Groq analysis call fails. If only one key is set, the app uses that provider directly.

```powershell
# Groq primary
$env:GROQ_API_KEY = "your-groq-api-key"

# Gemini backup
$env:GEMINI_API_KEY = "your-gemini-api-key"
```

The defaults are Groq `openai/gpt-oss-120b` and Gemini `gemini-4-hydrogen`. Both support structured analysis output and currently have free-tier access. You can override them with `$env:GROQ_MODEL` or `$env:GEMINI_MODEL`. Free-tier quotas and model availability can change. Create keys at [Groq Console](https://console.groq.com/keys) and [Google AI Studio](https://aistudio.google.com/api-keys).

## Run

```powershell
uvicorn main:app --reload
```

FastAPI's interactive docs are at `http://127.0.0.1:8000/docs`.

## Example request

You can optionally pass environment context with the `context` query parameter; the report echoes it in JSON and Markdown and the analyzer uses it when classifying risk and proposing next steps.

Fetch CVEs published in the last seven days:

```bash
curl -X POST "http://127.0.0.1:8000/analyze/cve-threats?days_back=7"
```

Add a keyword filter (spaces should be URL encoded):

```bash
curl -X POST "http://127.0.0.1:8000/analyze/cve-threats?days_back=7&keyword=Microsoft%20Windows"
```

The response includes the query, count of CVEs analyzed, severity totals, normalized NVD data, LLM analysis for each CVE, the provider used for each analysis, and a `markdown_summary` string. The collector requests the first NVD page only; its size defaults to 25 and can be changed with `NVD_RESULTS_PER_PAGE` (NVD allows up to 2,000 per page). The analyzer groups records into batches of eight by default, capped at ten. Set `LLM_ANALYSIS_BATCH_SIZE` to a value from 1 to 10 to change the batch size. NVD date filters support up to 120 days.

If a Groq batch fails with `tool_use_failed`, the analyzer retries it once with `tool_choice=auto`. If that retry or another Groq call fails, it switches to Gemini. The Uvicorn logs show batch failures, fallback paths, and the provider that returned the final structured results.

## Log upload

The dashboard supports both file upload and pasted log text. The API accepts a file in the `file` field or plain text in the `log_text` multipart field; both follow the same analysis path. Add an optional `context` form field to tailor the analyzer's severity and recommendations.

Upload a plain-text `.log` file as multipart form field `file`. The parser recognizes Apache/Nginx combined access lines, auth/SSH syslog lines, and falls back to scanning unrecognized text. It extracts timestamps, source IPs, request/action text, status/result, and common `product/version` tokens.

The rule detector flags repeated authentication failures or HTTP 401/403 responses from one IP at **5 or more events in 60 seconds**. Override these defaults with `LOG_BRUTE_FORCE_THRESHOLD` and `LOG_BRUTE_FORCE_WINDOW_SECONDS`. It also scans for common SQL injection, XSS, and path-traversal strings, and applies a small local version-age heuristic for selected server software. These are prototype checks, not a complete threat detector.

The CVE cross-reference searches NVD by each distinct extracted software/version string without a published-date filter, then includes up to five matches per string. Since public NVD access is rate-limited, the log pipeline waits six seconds between software lookups when `NVD_API_KEY` is not set. Set `NVD_LOOKUP_DELAY_SECONDS` to change the wait, or set the optional `NVD_API_KEY` environment variable for an NVD API key. Findings are analyzed in the same configurable LLM batches described above.

### Try the included sample

`sample_security.log` contains five failed login responses from one IP in 28 seconds, a SQL injection attempt, and an Apache `2.4.49` banner. Upload it with:

```bash
curl -X POST "http://127.0.0.1:8000/analyze/log-upload" \
  -F "file=@sample_security.log;type=text/plain"
```

The response contains the detected log format, parsed entries, extracted `software_versions`, findings with affected IPs/line numbers/evidence, LLM risk explanations and next steps, CVE matches where NVD returns them, severity counts, and `markdown_summary`.

## React dashboard

The separate `frontend/` app provides a dark SOC-style interface for both analysis routes. It includes upload/drop support, one-click sample-log analysis, severity summaries, evidence views, and Markdown report download. Progress is driven by actual LangGraph node completions through an in-memory status endpoint; the report endpoints still return their same final JSON shapes.

Run the backend in one terminal:

```powershell
uvicorn main:app --reload
```

In a second terminal, install and run the frontend:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. The frontend calls `http://127.0.0.1:8000` directly. To change that address, copy `.env.example` to `.env.local` inside `frontend/` and set `VITE_API_BASE_URL`. FastAPI's CORS configuration allows the Vite development origins on port 5173. Vite 7 requires Node.js 20.19+ or 22.12+.

## Vercel deployment

This repository is configured as one Vercel project with two services on one deployment domain:

- **`app`** builds the FastAPI backend from the repository root using `main:app` and `requirements.txt`.
- **`frontend`** builds the Vite app from `frontend/`.
- Requests under `/analyze/`, plus `/openapi.json`, `/docs`, and `/redoc`, route to `app`. All other paths route to `frontend`.

In the Vercel project dashboard, set the project's **Framework Preset** to **Services** and add `GROQ_API_KEY` plus `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) under **Settings → Environment Variables**. Choose the environments where you want the app available, then deploy. The two services share the deployment URL, so the frontend makes same-origin API requests; `CORS_ALLOWED_ORIGINS` and `VITE_API_BASE_URL` are not needed for the Vercel deployment. The `.env.example` value for `VITE_API_BASE_URL` is for local development.

No service binding is configured because the React app runs in the user's browser and calls the public same-origin `/analyze/...` paths through the rewrites. Vercel bindings are available only to server-side functions at runtime; they cannot be read by the static Vite build or browser code. If a server-side frontend function is added later to call the API privately, declare the binding on that caller.

The backend function is configured for a 300-second maximum duration for compatibility with Vercel Hobby. Pro/Enterprise can use longer function durations. The actual bundled dependency size should be checked in the Vercel build logs; a local installed-package estimate was about 86 MiB, not a measurement of Vercel's final bundle. The default function request-body limit is 4.5 MB, which applies to log uploads.
