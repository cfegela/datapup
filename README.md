<p align="center">
  <img src="./public/images/datapup-logo.jpeg" alt="datapup.io logo" width="220" />
</p>

# datapup.io

**datapup.io** is a lightweight, zero-instrumentation, pull-only Cloudflare monitoring and auto-discovery platform built on a single **Cloudflare Worker with Static Assets**, **Cron Triggers**, **Hono (TypeScript)**, **Cloudflare D1 (SQLite)**, **Workers AI**, and a vanilla JavaScript SPA with vendored Chart.js.

---

## Screenshots

### Application Dashboard
Correlated metrics + logs AI summary, core Worker & Edge HTTP charts, conditional D1/R2/Durable Objects/Workers AI panels, slow query inspection, and bound resource topology.

![Application Dashboard](./screenshots/03-dashboard.png)

### Workers Logs
On-demand Cloudflare Workers Observability logs with level filtering, search, and expandable JSON payloads.

![Workers Logs](./screenshots/03.5-logs.png)

### Applications
Auto-discovered Cloudflare applications across linked accounts with active alert status.

![Applications](./screenshots/02-applications.png)

### Alerts & Outbound Webhooks
Live alert feed, configurable built-in alert rules, and signed Generic JSON / Slack / Discord webhooks.

![Alerts & Outbound Webhooks](./screenshots/04-alerts.png)

### Cloudflare Accounts
Multi-account onboarding with read-only token verification, discovery status, and manual poll controls.

![Cloudflare Accounts](./screenshots/05-accounts.png)

### Login
Multi-tenant authentication with invite-based organization registration.

![Login](./screenshots/01-login.png)

---

## Architecture & Features

- **Multi-Tenant Organizations:** Isolated tenant organizations created via single-use, expiring invite codes issued by the `system_admin` (`admin@datapup.io`).
  - `system_admin`: manages organizations, invite codes, and per-org support actions (list members, add org admin, reset password, deactivate/reactivate).
  - `org_admin`: manages organization users, links/edits/deletes multiple Cloudflare accounts, runs manual discovery/polling, configures alert rules & outbound webhooks, and manages topology overrides.
  - `user`: read-only access to applications, dashboards, resources, and alerts within their organization.
- **Least-Privilege Onboarding & Encryption:** Verifies Cloudflare tokens via `/user/tokens/verify`, probes GraphQL Account Analytics permissions, and encrypts tokens at rest with Web Crypto **AES-256-GCM** (`TOKEN_ENCRYPTION_KEY`).
- **Auto-Discovery & Topology Grouping:** Enumerates Workers Scripts, D1 Databases, R2 Buckets, Durable Object Namespaces, and Zones/Routes. Maps resources via direct binding inspection (`high`), naming heuristic fallback (`medium`), and an `Account Shared Infrastructure` bucket (`low`), with archival lifecycle handling.
- **Two-Tier Pull-Only Telemetry Pipeline:**
  - **Fast Poller (`*/1 * * * *`):** Consolidated GraphQL queries for Workers invocations/latency/subrequests, Zone HTTP status codes (2xx/3xx/4xx/404/5xx & cache hits), D1 analytics, Durable Object invocations & isolate memory, and Workers AI inferences/Neurons with **ABR sampling compensation**.
  - **Slow Poller (`*/15 * * * *`):** Auto-discovery + D1 storage & top slow queries, R2 Class A/B ops/storage/bandwidth, and Durable Object persistent storage.
- **Dynamic 5-Row Application Dashboards:** Core Health & Edge Traffic (always rendered) plus conditional D1, R2, Durable Objects, and Workers AI panels, with **Sparse Window Resolution** (zero-fill vs null-gap rendering).
- **Default Alert Rules & Outbound Webhooks:** 7 built-in alert rules (`worker_error_spike`, `static_asset_404_surge`, `d1_scan_inefficiency`, `d1_storage_warning`, `r2_storage_threshold`, `do_memory_leak_creep`, `ai_burn_exceeded`) with automatic resolution and signed Generic JSON / Slack / Discord webhooks.

---

## Local Development

### 1. Install & Configure
```bash
npm install
cp .dev.vars.example .dev.vars
```

### 2. Initialize Local D1 Database
```bash
npm run db:migrate:local
npm run db:seed:local
```

Default seeded system admin credentials:
- **Email:** `admin@datapup.io`
- **Password:** `admin123` *(prompted to change on first login)*

### 3. Run Locally
```bash
npm run dev
```

Open **http://localhost:8787** — Wrangler serves the SPA frontend, Hono API, Cron Triggers, and local D1 SQLite database on one port.

---

## Commands

| Task | Command |
| :--- | :--- |
| Start local dev server | `npm run dev` |
| TypeScript typecheck | `npm run typecheck` |
| Run API & pipeline tests (`workerd` + D1) | `npm test` |
| Run frontend & CSP tests (`jsdom`) | `npm run test:web` |
| Run all tests | `npm run test:all` |
| Apply local D1 migrations | `npm run db:migrate:local` |
| Seed default system admin locally | `npm run db:seed:local` |
| Reset local D1 database | `npm run db:reset:local` |

---

## Deploying to Cloudflare (`datapup.io`)

1. Authenticate Wrangler:
   ```bash
   npx wrangler login
   ```
2. Create the production D1 database and update `database_id` in `wrangler.jsonc`:
   ```bash
   npx wrangler d1 create datapup-db
   ```
3. Apply remote migrations and seed the default system admin:
   ```bash
   npm run db:migrate:remote
   npm run db:seed:remote
   ```
4. Set required production secrets (`openssl rand -base64 32` for each):
   ```bash
   npx wrangler secret put JWT_ACCESS_SECRET
   npx wrangler secret put TOKEN_ENCRYPTION_KEY
   ```
5. Deploy Worker, Cron Triggers, Custom Domains (`datapup.io` / `www.datapup.io`) & Static Assets:
   ```bash
   npm run deploy
   ```
