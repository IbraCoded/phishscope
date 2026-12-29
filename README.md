# PhishScope

[![CI](https://github.com/IbraCoded/phishscope/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/IbraCoded/phishscope/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Live site](https://img.shields.io/badge/live-phishscope.ibracoded.dev-2ea44f)](https://phishscope.ibracoded.dev)

**Is this link a scam?** Paste a suspicious link, or the whole message it came in. PhishScope opens it for you, says how worried to be, and explains why in plain English.

It's made for people in the UK and Nigeria, and knows the banks, delivery firms and government bodies that scammers copy there.

**[Try it at phishscope.ibracoded.dev](https://phishscope.ibracoded.dev)**

> **Status:** early, and live. Verdicts currently come from hand-written rules, not machine learning. PhishScope can be wrong, and "no warning signs" is never a promise that a site is safe.

<img src="docs/images/result.png" width="420" alt="PhishScope checking a text about an unpaid FRSC traffic fine. The result says: This looks like a scam. The page presents itself as FRSC, but the address isn't theirs. Don't open it, and don't enter anything.">

*An example with a made-up page and address.*

## What works today

- **Website:** paste a link or message, get a verdict, the reasons and what to do next.
- **Telegram bot:** forward a message or send a link in a private chat.
- **Collector:** saves labelled scam and honest pages over time, ready for training the first model.

## How a check works

```mermaid
flowchart LR
    A[Link or message] --> B[Find the link]
    B --> C[Open the page safely]
    B --> D[Look up the site]
    C --> E[Score the evidence]
    D --> E
    E --> F[Verdict, reasons and advice]
```

It looks at three kinds of evidence:

| Evidence | Examples |
|---|---|
| The address | Misspelled brands, look-alike letters, a brand's name on a site it doesn't own, fake "gov" addresses |
| The page | Claims to be a brand it isn't, asks for a card PIN, BVN or one-time code, uses wording that rushes you |
| Outside records | How new the address is, its security certificate, its popularity, and Google Safe Browsing |

Each finding has a weight. Together they give one of four results: no warning signs, worth a second look, be very careful, or looks like a scam.

## Engineering choices

- **Opening hostile links safely.** Every address is checked before connecting, and the connection goes to the exact address that was checked. This blocks links that try to reach private networks (SSRF and DNS rebinding). Page size, time and redirects are limited, and page scripts never run.
- **One scoring function.** The website, the bot and the collector all use it, so saved training data follows the same rules. The collector leaves out Google's answers.
- **False alarms are tested first.** A suite of ordinary honest pages must stay quiet before any change is merged. A checker that warns about everything teaches people to ignore it.
- **Little is kept.** For each check we save the site's name, what our own checks found and any feedback, not the message or the full link. Links are sent to Google Safe Browsing. See the [privacy page](https://phishscope.ibracoded.dev/privacy).
- **Small, locked-down containers.** They have read-only files, no special privileges, and limits on memory and processor use.

## Built with

Python 3.12, FastAPI, PostgreSQL, SQLAlchemy, Alembic, httpx, Docker Compose, Caddy and GitHub Actions. It runs on a single VPS.

## Run it locally

You need [uv](https://docs.astral.sh/uv/), Docker, `curl` and `unzip`.

```bash
git clone https://github.com/IbraCoded/phishscope.git
cd phishscope
docker compose up -d postgres

cd backend
uv sync
cp .env.example .env
bash scripts/fetch_data.sh
uv run alembic upgrade head
uv run uvicorn phishscope.main:create_app --factory --reload
```

Then open <http://localhost:8000>.

Both keys in `.env` are optional for the website. Without a Google Safe Browsing key, that lookup is skipped. To run the bot, add a Telegram token from @BotFather, then:

```bash
uv run python -m phishscope.bot
```

**Don't run the collector on your own computer.** It opens live scam pages.

### Run the checks

From `backend/`:

```bash
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run pytest
```

The database tests skip themselves if Postgres isn't running.

## Project layout

```
backend/
  src/phishscope/
    detection/     addresses, brands, look-alikes and page reading
    net/           opening untrusted links safely
    lookups/       domain age, DNS, certificates, popularity, Safe Browsing
    web/           the website
    scoring.py     evidence in, verdict out
    checker.py     one check, start to finish
    bot.py         Telegram bot
    collector.py   labelled pages for training
    store.py       everything saved in Postgres
  data/brands.yaml the brands PhishScope protects
  tests/
deploy/            production setup, deployment and encrypted backups
```

Every push and pull request is linted, type-checked and tested. If the checks pass on `main`, a new image is built and deployed automatically. If a new version causes problems, see [going back to an older version](docs/rollback.md).

## Security

Found a security problem? Please report it privately. See [SECURITY.md](SECURITY.md).

## Known limits

- The rule weights are informed guesses, not yet measured against real results.
- Pages that need JavaScript can't be read fully. PhishScope says so instead of guessing.
- Some scam sites show a harmless page to servers like ours.
- The bot checks only the first visible link in a message, and can't read screenshots.
- Only the brands in `brands.yaml` get look-alike protection.

## Roadmap

- [x] **Live checker:** website, Telegram bot, collector and automatic deployment
- [ ] **Trust and measurement:** repeat Google checks over time, to see who spots a scam first, and by how long
- [ ] **Reliability:** better handling of hidden links, several links and busy periods
- [ ] **First ML model:** compared fairly with the rules, and released only if it catches more without more false alarms
- [ ] **Design uplift:** a simpler, friendlier site, tested with people in the UK and Nigeria
- [ ] **More places to use it:** Discord and an installable site
- [ ] **MLOps:** scheduled retraining, checks before release, monitoring and easy rollback
- [ ] **Investigator agent:** AI gathers evidence on disputed cases, and a person decides
- [ ] **Browser extension**

Plans may change as the measurements come in.

## Licence

No licence has been chosen yet. You're welcome to read the code, but please ask before reusing it.

---

Built by [Ibrahim Adeshina](https://ibracoded.dev).
