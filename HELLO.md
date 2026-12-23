# Hello

Chat app on Cloudflare Workers, D1 and Durable Objects (free plan).

- worker.js: API and pages
- hub.js: realtime (WebSocket)
- assets.js: the web app (HTML, CSS, JS, icon)
- util.js: helpers
- wrangler.jsonc: deploy settings
- schema.sql: database tables

Deploy with Cloudflare Workers Builds (deploy command: npx wrangler deploy).
Secrets are already set on the Worker. Never put them in this repo.
