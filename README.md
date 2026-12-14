# Second brain

A personal second brain laid out like a classifieds index: boards of short, editable posts. You can capture, file, tag, pin, search and mark posts done. It runs as a small Node server with a Postgres database, behind a single password.

## Deploy on Railway

1. **New project → Deploy from GitHub repo** and pick this repository.
2. In the same project, **+ New → Database → PostgreSQL**.
3. Open the app service → **Variables** and add:
   - `DATABASE_URL`: reference the Postgres service's `DATABASE_URL` (`${{Postgres.DATABASE_URL}}`)
   - `APP_PASSWORD`: the password you'll sign in with
   - `SESSION_SECRET`: a long random string (for example the output of `openssl rand -hex 32`)
   - `ANTHROPIC_API_KEY` (optional): turns on Brain dump sorting. Create a key at console.anthropic.com. Each sort costs about a cent.
4. App service → **Settings → Networking → Generate domain**.
5. Open the domain and sign in.

Railway runs `npm start`. The server creates its one table (`docs`) on first boot.

## Run locally

```bash
npm install
```

```bash
APP_PASSWORD=pick-one SESSION_SECRET=$(openssl rand -hex 32) DATABASE_URL=postgres://user@localhost:5432/brain npm start
```

Then open http://localhost:3000.

## How it's built

- `server.js`: Express. It handles sign-in (an HMAC-signed cookie that lasts 90 days, with 5 tries per 15 minutes) and a JSON API (`GET /api/all`, `PUT`/`DELETE /api/:col/:id` for `boards` and `posts`), and serves `public/`.
- `public/index.html`: the whole app, with no build step. It syncs every 30 seconds and whenever the tab regains focus.
- `login.html`: the sign-in page.
