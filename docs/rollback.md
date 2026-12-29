# Going back to an older version

Use this when a new version is live and causing problems. It replaces the website, the bot and the collector with an older version. The database keeps its rows and tables.

## Steps

1. **Pick the version.** If a deploy has just failed, its log ends with the command to go back. Otherwise, list the versions that were built and deployed, newest first:

   ```bash
   gh run list --branch main --event push --status success --json headSha,displayTitle,createdAt
   ```

2. **Go back.** On the server, from the project folder:

   ```bash
   deploy/deploy.sh <the full 40-character commit>
   ```

   It should say `Older than the database, so leaving the database as it is` if that version is older than the last one to update the database, then `deployed`.

3. **Check it.** Open <https://phishscope.ibracoded.dev/readyz>, check an ordinary link on the website, and send one to the bot.

4. **Undo the change on `main`.** Until you do, the next merge puts the problem back.

To go forward again, merge the fix as usual, or run `deploy/deploy.sh` with a newer commit.

## Going back past 29 December 2026

- **Before commit `0f7691f`:** empty the saved lookups, or that version can miss sites that Google lists, for up to 12 hours. From `deploy/` on the server:

  ```bash
  docker compose -f compose.prod.yml exec postgres psql -U phishscope -d phishscope -c "TRUNCATE facts_cache"
  ```

- **Before this guide was added:** the older version brings its own older `deploy.sh`. From there, go straight to the newest version. That script can't move between older versions once the database has changed, and trying takes the site down.

## Don't start it by hand

After going back, don't run `docker compose up` yourself. It tries to update the database first, which an older version can't do, and the site stops. Use `deploy/deploy.sh`. A server restart is fine.

## Why it works

- `deploy.sh` updates the database before it replaces anything. If that fails, the version already running stays up.
- It remembers which version last changed the database, as `DATABASE_TAG` in `deploy/.env`. For anything older, it leaves the database alone.
- The older version can run with newer tables there because we **add first, and remove in a later release**. Renaming or removing something that the previous version still uses breaks this.

## Practise

```bash
deploy/rehearse.sh
```

This runs the real script, Compose file and image on your own computer, with a separate database and made-up rows. It goes back and forward across database changes, then tries a database change that fails and a version that can't be downloaded. The collector and the bot are replaced with stand-ins, and nothing can reach the internet. It takes about a minute once the images have been built.

Run it after changing `deploy.sh` or `compose.prod.yml`.
