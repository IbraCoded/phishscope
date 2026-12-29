"""The Telegram bot: forward it a suspicious message and it answers.

    uv run python -m phishscope.bot

It asks Telegram for new messages in a loop ("long polling") rather than having Telegram
call us, so it needs no public address and works from a laptop.
"""

import asyncio
import html
import uuid
from typing import Any

import httpx
import structlog

from phishscope.advisory import Credit
from phishscope.checker import Checker, Verdict, open_checker
from phishscope.config import get_settings
from phishscope.detection.hosts import InvalidLink
from phishscope.logs import configure_logging
from phishscope.main import RateLimiter
from phishscope.scoring import Level
from phishscope.store import Store

log = structlog.get_logger(__name__)

WELCOME = (
    "Forward me a suspicious message, or paste a link, and I'll look for signs of a scam.\n\n"
    "I open the link for you, so you don't have to. Don't send me password-reset or sign-in "
    "links. I keep the site's name and what my own checks found, not your message.\n\n"
    "I can be wrong. I may miss a scam, or warn about an honest site. I send the link to Google "
    "Safe Browsing, which may share it with others. Google can't guarantee its information is "
    "complete or free of mistakes.\n\n"
    "Each answer is only what I found when you sent the link. Sites change, so send it again if "
    "you come back to it later."
)
NO_PREVIEW = {"link_preview_options": {"is_disabled": True}}
ICONS = {Level.NONE: "⚪", Level.NOTICE: "🟡", Level.CAREFUL: "🟠", Level.DANGER: "🔴"}


class Bot:
    def __init__(self, http: httpx.AsyncClient, token: str, checker: Checker, store: Store) -> None:
        self._http = http
        self._base = f"https://api.telegram.org/bot{token}"
        self._checker = checker
        self._store = store
        self._limiter = RateLimiter(limit=10)
        self._slots = asyncio.Semaphore(5)

    async def run(self) -> None:
        after = 0
        while True:
            try:
                updates = await self._call("getUpdates", offset=after, timeout=50)
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("telegram_unreachable", error=type(exc).__name__)
                await asyncio.sleep(5)
                continue
            # All at once, so one slow site doesn't keep everyone else waiting.
            await asyncio.gather(*(self.handle(update) for update in updates))
            if updates:
                after = updates[-1]["update_id"] + 1

    async def handle(self, update: dict[str, Any]) -> None:
        try:
            async with self._slots:
                if tap := update.get("callback_query"):
                    await self._on_tap(tap)
                elif (message := update.get("message")) and message["chat"]["type"] == "private":
                    await self._on_message(message)
        except Exception:  # one bad message must not stop the bot
            log.exception("update_failed")

    async def _on_message(self, message: dict[str, Any]) -> None:
        chat = message["chat"]["id"]
        text = message.get("text") or message.get("caption") or ""
        if text.startswith("/"):
            await self._say(chat, WELCOME)
            return
        if not self._limiter.allow(str(chat)):
            await self._say(chat, "That's a lot of links. Wait a minute and try again.")
            return
        try:
            verdict = await self._checker.check(text, source="telegram", visitor=str(chat))
        except InvalidLink as exc:
            await self._say(chat, html.escape(str(exc)))
            return
        buttons = [
            {"text": "It was a scam", "callback_data": f"scam:{verdict.check_id}"},
            {"text": "It was genuine", "callback_data": f"genuine:{verdict.check_id}"},
        ]
        await self._say(chat, reply(verdict), reply_markup={"inline_keyboard": [buttons]})

    async def _on_tap(self, tap: dict[str, Any]) -> None:
        answer, _, check_id = tap.get("data", "").partition(":")
        thanks = "Thank you"
        if answer in {"scam", "genuine"}:
            await self._store.save_feedback(uuid.UUID(check_id), was_scam=answer == "scam")
        else:  # "y" or "n", from when we asked "Were we right?"
            thanks = "That button is out of date. Send the link again."
        await self._call("answerCallbackQuery", callback_query_id=tap["id"], text=thanks)

    async def _say(self, chat: int, text: str, **extra: Any) -> None:
        await self._call("sendMessage", chat_id=chat, text=text, parse_mode="HTML", **NO_PREVIEW, **extra)

    async def _call(self, method: str, **params: Any) -> Any:
        response = await self._http.post(f"{self._base}/{method}", json=params)
        data = response.json()
        if not data.get("ok"):
            raise ValueError(f"{method}: {data.get('description')}")
        return data["result"]


def reply(verdict: Verdict) -> str:
    # <code> stops Telegram turning the scam address into something people can tap.
    lines = [f"{ICONS[verdict.level]} <b>{html.escape(verdict.headline)}</b>"]
    lines.append(f"<code>{html.escape(verdict.host)}</code>")
    if verdict.leads_to:
        lines.append(f"The link leads to <code>{html.escape(verdict.leads_to)}</code>")
    reasons = [f"• {_no_links(reason)}" for reason in verdict.reasons]
    if verdict.credit:
        reasons.insert(1, _credit(verdict.credit))  # Google's reason is always the first
    lines += ["", *reasons, "", _no_links(verdict.advice), ""]
    if verdict.caution:
        lines.append(html.escape(verdict.caution))
    # The message stays in the chat long after our answer goes out of date.
    lines.append("This is what we found when you sent the link. Send it again if you check back later.")
    lines += ["", "Do you know if this was a scam?"]
    return "\n".join(lines)


def _credit(credit: Credit) -> str:
    line = f"{_link(credit.link, credit.text)}. {html.escape(credit.notice, quote=False)}"
    return f"{line} {_link(credit.learn_more, 'Learn more')}." if credit.learn_more else line


def _link(url: str, text: str) -> str:
    return f'<a href="{html.escape(url)}">{html.escape(text)}</a>'


def _no_links(text: str) -> str:
    """Wrap anything with a dot inside a word in <code>, for the same reason."""
    return " ".join(
        f"<code>{html.escape(word)}</code>" if "." in word.rstrip(".") else html.escape(word)
        for word in text.split(" ")
    )


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    token = settings.telegram_bot_token.get_secret_value() if settings.telegram_bot_token else ""
    if not token:
        raise SystemExit("Set PHISHSCOPE_TELEGRAM_BOT_TOKEN first")
    async with open_checker(settings) as (checker, store), httpx.AsyncClient(timeout=60) as http:
        log.info("bot_started")
        await Bot(http, token, checker, store).run()


if __name__ == "__main__":
    asyncio.run(main())
