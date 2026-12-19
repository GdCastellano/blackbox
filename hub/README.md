# BlackBox Fleet Hub + PWA (BYOH — \$0 to host)

Deploy your own private Fleet Hub + installable PWA on **Cloudflare Workers + D1** free tier (100k requests/day, 5 GB storage, **\$0/month**). Every user owns their own database and secret token.

## 3-Step Deploy

```bash
cd hub
npx wrangler d1 create blackbox-fleet
# Copy the returned database_id into wrangler.toml

npx wrangler d1 execute blackbox-fleet --remote --file=schema.sql
npx wrangler secret put HUB_SECRET
npx wrangler deploy
```

## What You Get

- **Installable PWA:** Open `https://<your-worker>.workers.dev/`, enter `HUB_SECRET`, and tap **Add to Home Screen** on iPhone/Android/desktop.
- **Ingest API (`POST /api/ingest`):** Send heartbeats every 10 s from any Windows PC or Linux VPS with header `X-BlackBox-Token: <HUB_SECRET>`.
- **Fleet MCP (`POST /mcp`):** Connect Hermes, Claude, Codex, Gemini, Cursor or Grok with `Authorization: Bearer <HUB_SECRET>` and ask *"How are my laptop and 2 VPS doing?"*.

## Quick Heartbeat Test (Linux VPS / bash)

```bash
curl -X POST https://<your-worker>.workers.dev/api/ingest \
  -H "Content-Type: application/json" \
  -H "X-BlackBox-Token: <HUB_SECRET>" \
  -d '{"hostname":"vps-1","os":"linux","cpuPct":18.4,"ramPct":42.1,"load1":0.35}'
```
