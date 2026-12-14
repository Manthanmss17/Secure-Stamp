# Reverse Proxy & TLS Configuration (P3.d)

1. Terminate TLS 1.2+ at Caddy (`deploy/Caddyfile`) or Nginx (`deploy/nginx.conf`).
2. Bind Uvicorn strictly to loopback or the internal Docker bridge network and enable trusted proxy headers ONLY from the known proxy IP:
   ```bash
   uvicorn backend.app.main:app \
     --host 127.0.0.1 \
     --port 8000 \
     --proxy-headers \
     --forwarded-allow-ips="10.0.0.5"
   ```
3. Set `TRUSTED_PROXY_IPS=10.0.0.5` (comma-separated exact proxy peer IPs) in the backend process environment so `backend/app/core/auth.py` ignores `X-Forwarded-For` and `X-Forwarded-Proto` headers sent by untrusted peers.
4. Keep `CORS_ALLOWED_ORIGINS` set strictly to the HTTPS web/desktop origins (never `*`).
