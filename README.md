# Outing Backend Server (`IOS_APP_Backend`)

FastAPI + SQLite3 backend for the **Outing** iOS application, configured for **Vercel Serverless** and local/VPS deployment.

## Features
- **REST API + WebSockets** (`main.py`) for Outings, RSVPs, Venue Cards, Consensus Locking, Live Chat, Memories, Stories, Crews, Friends, Live Radar, and Proximity Events.
- **Sliding-Window Rate Limiting** (`RateLimitMiddleware`):
  - General API routes: **120 requests / 60s** per IP
  - Auth routes (`/api/auth/*`): **20 requests / 60s** per IP
  - Returns `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers.
- **Vercel-Ready Storage**: Automatically uses `/tmp/outing.db` on Vercel serverless (seeded from bundled `outing.db`) and `./outing.db` locally.

## Deploy on Vercel
1. Import `naitikdhimandev-cyber/IOS_APP_Backend` in [Vercel](https://vercel.com).
2. Vercel auto-detects `vercel.json` and `requirements.txt` (`@vercel/python`).
3. Click **Deploy** and test `GET /api/health`.

## Run Locally
```bash
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```
