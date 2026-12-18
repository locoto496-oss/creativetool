# Doc Studio — Deployment Guide

Self-hosted FastAPI app. Docker-ready, single container, SQLite storage.

## Quick deploy (any Docker host / Railway / Render / Fly.io)

```bash
docker build -t docstudio .
docker run -d -p 8000:8000 \
  -e APP_KEY=your-secret-key \
  -e HF_TOKEN=hf_xxxxxxxx \
  -v docstudio-data:/app/uploads \
  docstudio
```

## Northflank

1. **Push the repo to GitHub** (Northflank builds from git or a Docker image).
2. In Northflank: **Add Service → Git Repository** → select the repo.
3. Build settings: it auto-detects the `Dockerfile`. Set:
   - **Port**: `8000` (the Dockerfile uses `$PORT`, Northflank injects it)
4. **Environment variables** (Service → Variables):
   | Var | Required | Purpose |
   |---|---|---|
   | `APP_KEY` | ✅ for public deploy | Login password — without it the app is open to anyone |
   | `HF_TOKEN` | optional | Enables free HF AI features (bg removal, caption, copy, sentiment) |
   | `LLM_API_KEY` / `LLM_BASE_URL` / `LLM_MODEL` | optional | Alternative LLM for copy gen |
   | `RATE_LIMIT` | optional | API calls/min/IP, default 120 |
5. **Persistent volume** (Service → Storage): mount at `/app/uploads`.
   This single volume persists `perf.db` (all SQLite data: creatives log, A/B tests,
   links, accounts, audit trail) plus generated outputs. Without it, redeploys wipe your data.
6. **Domain**: add a Northflank domain or custom domain; HTTPS is automatic.

## Render

1. Render Dashboard → **New → Web Service** → connect GitHub → select `locoto496-oss/creativetool`.
2. Render auto-detects the `Dockerfile`. Runtime: Docker. No build/start command needed.
3. **Environment** tab → add:
   | Var | Required | Purpose |
   |---|---|---|
   | `APP_KEY` | ✅ for public deploy | Login password — without it the app is open to anyone |
   | `HF_TOKEN` | optional | Enables free HF AI features |
   | `LLM_API_KEY` / `LLM_BASE_URL` / `LLM_MODEL` | optional | Alternative LLM for copy gen |
   | `RATE_LIMIT` | optional | API calls/min/IP, default 120 |
4. **Disk** (service → Disks → Add Disk): mount path `/app/uploads`, any size ≥1 GB.
   This persists `perf.db` (all SQLite data: creatives log, A/B tests, links, accounts,
   audit trail) plus generated outputs. Without it, every deploy wipes your data.
5. **Health Check Path**: `/api/health`
6. Free tier spins down after inactivity — first visit takes ~30–60s to wake.
   Paid instance ($7/mo) stays warm.

## Post-deploy checklist

- [ ] Set `APP_KEY` — verify `/login` gate works
- [ ] Confirm volume mounted — create a test link, redeploy, check it survives
- [ ] Public paths stay open: `/`, `/go/*`, `/api/ab/*`, `/api/health` (needed for ads)
- [ ] Optional: set `HF_TOKEN` for AI features

## Local dev

```bash
pip install -r requirements.txt
python app.py   # http://127.0.0.1:8000
```

Env vars for local auth testing: `APP_KEY=testkey123 python app.py`
