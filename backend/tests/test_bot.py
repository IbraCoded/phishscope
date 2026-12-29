import json
from typing import Any

import httpx
import pytest

from phishscope.bot import Bot
from phishscope.checker import Checker
from phishscope.lookups.facts import GoogleAnswer
from phishscope.store import MemoryStore

from .conftest import FakeInternet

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


async def test_google_is_credited_right_below_its_reason(
    bot: Bot, sent: Sent, internet: FakeInternet
) -> None:
    url = "https://paypal-login.com/"
    internet.google[url] = GoogleAnswer(listed=True, threats=("SOCIAL_ENGINEERING",))
    await bot.handle(message(url))
    lines = sent[0][1]["text"].splitlines()
    (reason,) = [n for n, line in enumerate(lines) if "may try to trick you" in line]
    credit = (
        '<a href="https://developers.google.com/safe-browsing/v4/advisory">Advisory provided by Google</a>'
    )
    assert credit in lines[reason + 1]
    assert '<a href="https://www.antiphishing.org/">Learn more</a>' in lines[reason + 1]
    assert lines[reason + 2].startswith("•")  # then our own reasons
    assert sent[0][1]["link_preview_options"] == {"is_disabled": True}


async def test_every_answer_says_when_it_was_true(bot: Bot, sent: Sent, internet: FakeInternet) -> None:
    internet.page("https://example.com", "<title>Hello</title>")
    await bot.handle(message("https://example.com"))
    await bot.handle(message("https://paypal-login.com"))
    for _, body in sent:
        assert "what we found when you sent the link" in body["text"]
        assert "Google" not in body["text"]
    assert ["can be wrong" in body["text"] for _, body in sent] == [False, True]


async def test_taps_are_recorded(bot: Bot, sent: Sent, store: MemoryStore) -> None:
    await bot.handle(message("https://example.com"))
    assert sent[0][1]["text"].endswith("Do you know if this was a scam?")
    scam, genuine = sent[0][1]["reply_markup"]["inline_keyboard"][0]
    for button, was_scam in ((scam, True), (genuine, False)):
        assert len(button["callback_data"]) <= 64  # Telegram's limit
        await bot.handle({"update_id": 2, "callback_query": {"id": "9", "data": button["callback_data"]}})
        assert list(store.feedback.values()) == [was_scam]
        assert sent[-1][0] == "answerCallbackQuery"


async def test_buttons_from_before_the_question_changed_are_not_misread(
    bot: Bot, sent: Sent, store: MemoryStore
) -> None:
    await bot.handle(message("https://example.com"))
    (check_id,) = store.checks
    await bot.handle({"update_id": 2, "callback_query": {"id": "9", "data": f"y:{check_id}"}})
    assert store.feedback == {}
    assert sent[-1][0] == "answerCallbackQuery"  # or the button would keep spinning


async def test_start_no_link_and_groups(bot: Bot, sent: Sent) -> None:
    await bot.handle(message("/start"))
    welcome = sent[-1][1]["text"]
    assert "Forward me" in welcome
    for notice in ("I can be wrong", "may share it with others", "can't guarantee", "when you sent"):
        assert notice in welcome
    await bot.handle(message("hello"))
    assert "couldn&#x27;t find" in sent[-1][1]["text"]
    count = len(sent)
    await bot.handle(message("https://example.com", kind="group"))
    assert len(sent) == count


async def test_a_strange_update_does_not_stop_the_bot(bot: Bot) -> None:
    await bot.handle({"update_id": 3, "message": {}})
    await bot.handle({"update_id": 4, "callback_query": {"id": "1", "data": "y:not-an-id"}})
