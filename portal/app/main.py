"""Веб-портал аналитика SOC-ML."""
import os
import secrets
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from .wazuh_repository import WazuhRepository, WazuhError

BASE_DIR = Path(__file__).resolve().parent
SECRET = os.environ.get("SOCML_PORTAL_SECRET") or secrets.token_hex(32)
app = FastAPI(title="SOC-ML — панель аналитика", docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=SECRET, same_site="lax", https_only=False)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
repo = WazuhRepository()


def csrf_token(request: Request):
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return request.session["csrf"]


def validate_csrf(request: Request, token: str):
    expected = request.session.get("csrf")
    if not expected or not secrets.compare_digest(expected, token):
        raise HTTPException(403, "Неверный защитный токен формы")


def render(request, template, **context):
    return templates.TemplateResponse(
        request=request, name=template,
        context={"csrf": csrf_token(request), **context}
    )


@app.get("/healthz")
def healthz():
    try:
        repo.ping()
    except WazuhError:
        return {"status": "degraded", "wazuh_connected": False}
    return {"status": "ok", "wazuh_connected": True}


@app.get("/")
def home():
    return RedirectResponse("/alerts", status_code=302)


@app.get("/alerts")
def alerts(request: Request, q: str = "", status: str = "all"):
    try:
        all_alerts = repo.alerts()
    except WazuhError as e:
        raise HTTPException(503, f"Не удалось получить предупреждения из Wazuh: {e}") from e
    q = q.strip()[:100]
    if status not in ("all", "pending", "tp", "fp", "uncertain"):
        status = "all"
    filtered = [a for a in all_alerts if (
        (not q or q.casefold() in " ".join([a["id"], a["title"], a["source_ip"], a["agent"], a["account"]]).casefold())
        and (status == "all" or (
            (status == "pending" and a["review"] is None) or
            (a["review"] is not None and a["review"]["verdict"] == status)
        ))
    )]
    stats = {
        "total": len(all_alerts),
        "pending": sum(a["review"] is None for a in all_alerts),
        "reviewed": sum(a["review"] is not None for a in all_alerts),
    }
    return render(request, "alerts.html", title="Очередь предупреждений", alerts=filtered,
                  stats=stats, query=q, status=status)


@app.get("/alerts/{alert_id}")
def detail(request: Request, alert_id: str, saved: bool = False):
    try:
        alert = repo.get_alert(alert_id)
    except WazuhError as e:
        raise HTTPException(503, f"Wazuh временно недоступен: {e}") from e
    if not alert:
        raise HTTPException(404, "Предупреждение не найдено")
    return render(request, "detail.html", title=f"Предупреждение {alert_id}", alert=alert, saved=saved)


@app.post("/alerts/{alert_id}/review")
def review(request: Request, alert_id: str, verdict: str = Form(...),
           note: str = Form(""), csrf: str = Form(...)):
    validate_csrf(request, csrf)
    if len(note) > 500:
        raise HTTPException(422, "Комментарий не должен превышать 500 символов")
    try:
        repo.record(alert_id, verdict, note)
    except WazuhError as e:
        raise HTTPException(503, f"Не удалось проверить предупреждение в Wazuh: {e}") from e
    except KeyError:
        raise HTTPException(404, "Предупреждение не найдено") from None
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    return RedirectResponse(f"/alerts/{alert_id}?saved=1", status_code=303)


@app.get("/analytics")
def analytics(request: Request):
    try:
        records = repo.alerts()
    except WazuhError as e:
        raise HTTPException(503, f"Wazuh временно недоступен: {e}") from e
    reviewed = [r for r in records if r["review"]]
    verdicts = {v: sum(r["review"]["verdict"] == v for r in reviewed) for v in ("tp", "fp", "uncertain")}
    return render(request, "analytics.html", title="Аналитика", total=len(records),
                  reviewed=len(reviewed), pending=len(records) - len(reviewed), verdicts=verdicts)

