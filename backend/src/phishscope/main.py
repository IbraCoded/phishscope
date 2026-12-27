"""The website and its API.

uv run uvicorn phishscope.main:create_app --factory --reload
"""

import asyncio
import time
import uuid
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from phishscope import __version__
from phishscope.checker import Checker, Verdict, open_checker
from phishscope.config import Settings, get_settings
from phishscope.detection.hosts import InvalidLink
from phishscope.logs import configure_logging
from phishscope.store import Store

WEB = Path(__file__).parent / "web"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=3, max_length=5000, description="A link, or a message containing one")


class FeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check_id: uuid.UUID
    was_right: bool


class RateLimiter:
    """At most `limit` calls a minute per visitor. In memory, because there is one API process."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._limit = limit
        self._clock = clock
        self._calls: defaultdict[str, deque[float]] = defaultdict(deque)

    def allow(self, who: str) -> bool:
        now = self._clock()
        if len(self._calls) > 10_000:  # forget visitors who have gone quiet
            for key in [k for k, calls in self._calls.items() if not calls or calls[-1] < now - 60]:
                del self._calls[key]
        calls = self._calls[who]
        while calls and calls[0] <= now - 60:
            calls.popleft()
        if len(calls) >= self._limit:
            return False
        calls.append(now)
        return True


def create_app(
    settings: Settings | None = None, checker: Checker | None = None, store: Store | None = None
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)
    limiter = RateLimiter(settings.checks_per_minute)
    slots = asyncio.Semaphore(settings.max_running_checks)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with open_checker(settings) as (app.state.checker, app.state.store):
            yield

    app = FastAPI(title="PhishScope", version=__version__, lifespan=None if checker else lifespan)
    app.state.checker, app.state.store = checker, store  # tests pass their own

    @app.middleware("http")
    async def around_every_request(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=uuid.uuid4().hex[:12])
        response = await call_next(request)
        # The generated API docs load scripts from elsewhere, so they keep their own rules.
        if request.url.path not in {"/docs", "/redoc"}:
            response.headers.update(SECURITY_HEADERS)
        return response

    @app.post("/api/check")
    async def check(body: CheckIn, request: Request) -> Verdict:
        visitor = request.client.host if request.client else "unknown"
        if not limiter.allow(visitor):
            raise HTTPException(429, "That's a lot of links. Wait a minute and try again.")
        if slots.locked():
            raise HTTPException(503, "We're very busy right now. Try again in a few seconds.")
        async with slots:
            try:
                verdict: Verdict = await request.app.state.checker.check(body.text, source="web")
            except InvalidLink as exc:
                raise HTTPException(422, str(exc)) from exc
        return verdict

    @app.post("/api/feedback", status_code=204)
    async def feedback(body: FeedbackIn, request: Request) -> Response:
        if not await request.app.state.store.save_feedback(body.check_id, body.was_right):
            raise HTTPException(404, "We don't have that check.")
        return Response(status_code=204)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        """The process is running."""
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz(request: Request) -> dict[str, str]:
        """The process is running and can reach its database."""
        await request.app.state.store.ping()
        return {"status": "ready"}

    @app.get("/", include_in_schema=False)
    async def home() -> FileResponse:
        return FileResponse(WEB / "index.html")

    @app.get("/privacy", include_in_schema=False)
    async def privacy() -> FileResponse:
        return FileResponse(WEB / "privacy.html")

    app.mount("/static", StaticFiles(directory=WEB), name="static")
    return app
