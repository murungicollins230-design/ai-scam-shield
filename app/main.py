"""AI Scam Shield - API and static frontend.

Privacy: message bodies are never written to disk or to logs. Only a
verdict/score may appear in the access log line, and that is off by default.
"""

import os
import time
from collections import defaultdict, deque
from datetime import date

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

load_dotenv()

from app import llm  # noqa: E402
from app.rules.engine import analyze  # noqa: E402

MAX_INPUT = int(os.getenv("MAX_INPUT_CHARS", "4000"))
RPM = int(os.getenv("RATE_LIMIT_PER_MINUTE", "6"))
LLM_DAY = int(os.getenv("RATE_LIMIT_LLM_PER_DAY", "300"))

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(BASE, "static")

app = FastAPI(title="AI Scam Shield", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")

_hits: dict[str, deque] = defaultdict(deque)
_llm_budget = {"day": None, "used": 0}


def _client(request: Request) -> str:
    # Render/proxies append the real address; the first entry is caller-controlled.
    fwd = request.headers.get("x-forwarded-for", "")
    parts = [p.strip() for p in fwd.split(",") if p.strip()]
    if parts:
        return parts[-1]
    return request.client.host if request.client else "anon"


def _allowed(ip: str) -> bool:
    now = time.time()
    q = _hits[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RPM:
        return False
    q.append(now)
    if len(_hits) > 5000:
        _hits.clear()
    return True


def _llm_budget_ok() -> bool:
    today = date.today()
    if _llm_budget["day"] != today:
        _llm_budget["day"] = today
        _llm_budget["used"] = 0
    if _llm_budget["used"] >= LLM_DAY:
        return False
    _llm_budget["used"] += 1
    return True


class Payload(BaseModel):
    text: str


@app.get("/")
def index() -> FileResponse:
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "llm": llm.available()}


@app.post("/api/analyze")
def api_analyze(payload: Payload, request: Request):
    text = (payload.text or "").strip()
    if not text:
        return JSONResponse({"error": "Paste a message first."}, status_code=400)
    if len(text) > MAX_INPUT:
        return JSONResponse(
            {"error": f"That message is too long. Limit is {MAX_INPUT} characters."},
            status_code=413,
        )
    if not _allowed(_client(request)):
        return JSONResponse(
            {"error": "Too many checks. Wait a minute and try again."}, status_code=429
        )

    result = analyze(text)
    result["engine"] = "rules"

    if llm.available() and _llm_budget_ok():
        if result["score"] < 15:
            # Rules found nothing. Ask for a cautious second opinion that can only
            # raise Looks Safe -> Suspicious, never lower a verdict.
            second = llm.second_opinion(text, result)
            if second and second["suspicious"]:
                result["score"] = max(result["score"], 20)
                result["verdict"] = "Suspicious"
                result["flags"].append({
                    "start": 0, "end": 0, "weight": 0,
                    "label": "AI sees signs this pattern list may not know",
                    "category": "llm", "text": "", "structural": True,
                })
                result["explanation"] = second["reason"]
                result["llm_explanation"] = second["reason"]
                result["engine"] = "rules+llm"
        else:
            better = llm.rewrite_explanation(text, result)
            if better:
                result["llm_explanation"] = better
                result["engine"] = "rules+llm"

    result["input_length"] = len(text)
    return result
