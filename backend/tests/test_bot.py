import json
from typing import Any

import httpx
import pytest

from phishscope.bot import Bot
from phishscope.checker import Checker
from phishscope.store import MemoryStore

Sent = list[tuple[str, dict[str, Any]]]


@pytest.fixture
def sent() -> Sent:
    return []


@pytest.fixture
def bot(checker: Checker, store: MemoryStore, sent: Sent) -> Bot:
    def telegram(request: httpx.Request) -> httpx.Response:
        sent.append((request.url.path.rsplit("/", 1)[-1], json.loads(request.content)))
        return httpx.Response(200, json={"ok": True, "result": {}})

    return Bot(httpx.AsyncClient(transport=httpx.MockTransport(telegram)), "TOKEN", checker, store)


def message(text: str, kind: str = "private") -> dict[str, Any]:
    return {"update_id": 1, "message": {"chat": {"id": 42, "type": kind}, "text": text}}


async def test_forwarded_scam_gets_a_warning_nobody_can_tap(bot: Bot, sent: Sent) -> None:
    await bot.handle(message("FRSC: pay now at frscgov.top/ng"))
    method, body = sent[0]
    assert method == "sendMessage"
    assert "<code>frscgov.top</code>" in body["text"]
    outside_code = body["text"].replace("<code>frscgov.top</code>", "")
    assert "frscgov.top" not in outside_code


async def test_taps_are_recorded(bot: Bot, sent: Sent, store: MemoryStore) -> None:
    await bot.handle(message("https://example.com"))
    button = sent[0][1]["reply_markup"]["inline_keyboard"][0][1]
    assert len(button["callback_data"]) <= 64  # Telegram's limit
    await bot.handle({"update_id": 2, "callback_query": {"id": "9", "data": button["callback_data"]}})
    assert list(store.feedback.values()) == [False]
    assert sent[-1][0] == "answerCallbackQuery"


async def test_start_no_link_and_groups(bot: Bot, sent: Sent) -> None:
    await bot.handle(message("/start"))
    assert "Forward me" in sent[-1][1]["text"]
    await bot.handle(message("hello"))
    assert "couldn&#x27;t find" in sent[-1][1]["text"]
    count = len(sent)
    await bot.handle(message("https://example.com", kind="group"))
    assert len(sent) == count


async def test_a_strange_update_does_not_stop_the_bot(bot: Bot) -> None:
    await bot.handle({"update_id": 3, "message": {}})
    await bot.handle({"update_id": 4, "callback_query": {"id": "1", "data": "y:not-an-id"}})
