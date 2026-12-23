"""FastAPI application: API, security middleware and the single-page UI."""

from __future__ import annotations

import hmac
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import DataError

from . import __version__
from .api import router
from .config import ROOT, get_settings
from .db import init_db

FRONTEND = ROOT / "frontend"
# Fresh per launch; injected into the page and required on every mutating
# API call, so another website open in the same browser can't drive Elucetic.
CSRF_TOKEN = secrets.token_urlsafe(32)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="Elucetic", version=__version__, lifespan=lifespan, docs_url="/api/docs", redoc_url=None)


def _allowed_hosts() -> set[str]:
    port = get_settings().port
    return {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", "127.0.0.1", "localhost"}


@app.middleware("http")
async def local_only_guard(request: Request, call_next):
    host = (request.headers.get("host") or "").lower()
    if host not in _allowed_hosts():
        return JSONResponse({"detail": "Elucetic only accepts requests addressed to localhost."}, status_code=403)
    # Browsers say where a request comes from. Another website (or another
    # local app) must not reach the API, not even with a plain link or image:
    # some reads, such as building a report, are recorded in the chain of custody.
    site = request.headers.get("sec-fetch-site", "")
    if request.url.path.startswith("/api/") and site not in ("", "same-origin", "none"):
        return JSONResponse({"detail": "Requests from other websites are not accepted."}, status_code=403)
    if request.url.path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
        supplied = request.headers.get("x-elucetic-token", "")
        if not hmac.compare_digest(supplied, CSRF_TOKEN):
            return JSONResponse({"detail": "Missing or invalid local security token. Reload the page."}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(DataError)
async def unusable_value(_: Request, __: DataError):
    """A number too large, or text the database can't hold: the request is at
    fault, not Elucetic."""
    return JSONResponse({"detail": "That request contains a value Elucetic can't use."}, status_code=422)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, exc: RequestValidationError):
    # Without echoing the input back: it may hold secrets, or text that can't be encoded.
    return JSONResponse({"detail": [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]},
                        status_code=422)


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"ok": True, "version": __version__}


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    from fastapi.responses import FileResponse

    return FileResponse(FRONTEND / "elucetic.svg", media_type="image/svg+xml")


app.include_router(router)
app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def index():
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    html = html.replace("__ELUCETIC_TOKEN__", CSRF_TOKEN).replace("__ELUCETIC_VERSION__", __version__)
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})
