# VibeBreaker — Single Linux VPS Production Deployment Runbook

> **Status:** Preparation only. Nothing has been bought or deployed. Wait for explicit approval before provisioning a server.
>
> **Tested so far:** `alembic upgrade head` on empty PostgreSQL 16, `pg_dump`/restore roundtrip, API → queue → worker → isolated `vibebreaker-scanner:latest` (`--network=none`, UID `10001`, payload deletion in `finally`), and all 8 container isolation proofs (non-root, read-only root & `/workspace`, no DB drivers, no secrets, no network, `/tmp` disk cap, 64 MB OOM-kill, timeout kill).
> **Not yet tested:** Full `deploy/docker-compose.prod.yml` with Caddy TLS and `systemd` host worker running under Rootless Docker on a real Linux VPS.

## 1. Monthly Cost Estimate

| Item | Recommended Option | Specs | Est. Cost |
|---|---|---|---|
| **VPS** | **Hetzner Cloud CX22** *(recommended)* | 2 vCPU, 4 GB RAM, 40 GB NVMe, 20 TB traffic | **~€4–€6 / mo (~$5–$7)** |
| **Alternative VPS** | DigitalOcean Basic Droplet | 2 vCPU, 4 GB RAM, 80 GB SSD | **~$24 / mo** |
| **Domain** | Cloudflare Registrar / Namecheap | 1 domain (`vibebreaker.yourdomain.com`) | **~$10–$12 / yr (~$1 / mo)** |
| **TLS / HTTPS** | Caddy (Let's Encrypt auto-TLS) | Automatic renewal | **$0** |
| **Total (recommended)** | Hetzner CX22 + domain | Full isolated invite-only scanner | **~$6–$8 / mo** |

## 2. Isolation Architecture (Why NO Docker Socket Is Mounted)

- Mounting `/var/run/docker.sock` inside a containerized worker is **equivalent to root on the host** — a compromised worker could spawn a privileged container mounting `/` and steal Postgres data, secrets, and host control.
- Instead, the production setup uses **no Docker socket inside any container**:
  - **Recommended:** Run `worker.py` via `systemd` under a dedicated unprivileged host user (`vb-worker`) using **Rootless Docker** (or **Rootless Podman**). Each scan runs in an ephemeral non-root container (`10001:10001`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=none`, CPU/memory/PID/tmpfs limits).
  - **Optional stronger kernel isolation:** Add **gVisor (`runsc`)** as the container runtime (`--runtime=runsc`) so untrusted parser/tool syscalls never hit the host Linux kernel directly.
- Startup guards in `backend/app/core/startup_checks.py` **refuse to boot** in `public_mode` or `queue` mode if:
  - `POSTGRES_PASSWORD` is empty or a default/weak password
  - `VIBEBREAKER_REQUIRE_INVITE=true` with empty `VIBEBREAKER_INVITE_CODE`
  - `VIBEBREAKER_SANDBOX_ENABLED` or `VIBEBREAKER_SANDBOX_REQUIRED` is `false`
  - `VIBEBREAKER_COOKIE_SECURE` is `false` or CORS allows `*` / `localhost` / `http://`

## 3. Firewall Setup (UFW)

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp    # SSH (restrict to your IP if static)
sudo ufw allow 80/tcp    # HTTP -> Caddy redirect to HTTPS
sudo ufw allow 443/tcp   # HTTPS
sudo ufw enable
```
*(PostgreSQL stays bound to `127.0.0.1:5432` and is unreachable from the internet.)*

## 4. Exact Deployment Steps (After Approval)

```bash
# 1. Create unprivileged worker user matching container UID/GID 10001 & shared upload dir
sudo groupadd -g 10001 vb-worker
sudo useradd -u 10001 -g 10001 -m -s /bin/bash vb-worker
sudo mkdir -p /var/lib/vibebreaker/uploads /var/backups/vibebreaker
sudo chown -R 10001:10001 /var/lib/vibebreaker/uploads
sudo chmod 700 /var/lib/vibebreaker/uploads /var/backups/vibebreaker

# 2. Install Rootless Docker for vb-worker (https://docs.docker.com/engine/security/rootless/)
sudo -u vb-worker dockerd-rootless-setuptool.sh install

# 3. Clone repo to /opt/vibebreaker and build scanner image as vb-worker
git clone https://github.com/zoro-uchiha-007/VibeBreaker.git /opt/vibebreaker
cd /opt/vibebreaker
sudo -u vb-worker docker build -f backend/Dockerfile.scanner -t vibebreaker-scanner:latest backend

# 4. Create deploy/.env.prod from deploy/.env.prod.example with strong openssl rand secrets
cp deploy/.env.prod.example deploy/.env.prod
chmod 600 deploy/.env.prod

# 5. Start Caddy + Postgres + Backend + Frontend
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env.prod up -d --build

# 6. Start worker.py via systemd under vb-worker (pointing to rootless DOCKER_HOST).
#    db is published on 127.0.0.1:5432, so the host worker connects to:
#      VIBEBREAKER_DATABASE_URL=postgresql://vibebreaker:<pw>@127.0.0.1:5432/vibebreaker
#    And translates backend's in-container /shared_uploads paths to host paths via:
#      VIBEBREAKER_SHARED_UPLOADS_DIR=/shared_uploads
#      VIBEBREAKER_SANDBOX_HOST_MOUNT_DIR=/var/lib/vibebreaker/uploads
#      VIBEBREAKER_TEMP_DIR=/var/lib/vibebreaker/uploads
#      VIBEBREAKER_WORKER_MODE=queue
#      VIBEBREAKER_SANDBOX_ENABLED=true
#      VIBEBREAKER_SANDBOX_REQUIRED=true
```

## 5. Kill Switch (Pause New Scans Immediately)
Set `VIBEBREAKER_SCANS_ENABLED=false` in `deploy/.env.prod`, then run:
```bash
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env.prod up -d backend
```
New scan endpoints immediately return HTTP `503`, while existing reports in History stay readable.

## 6. Logging, Monitoring & Backups
- **Logs (secret-free):** `SecretRedactingFilter` strips `vb_session`, `vb_invite`, `X-Invite-Code`, `Authorization: Bearer`, `ghp_`, `sk-`, `sb_secret_`, JWTs, and the literal invite code before log output.
- **Health monitoring:** Poll `https://vibebreaker.yourdomain.com/api/health` every 60 s (e.g. Uptime Kuma / Better Stack free tier). Alert on non-200 or `scans_enabled: false`.
- **Daily backups (7-day retention):** Add cron job:
  ```cron
  0 3 * * * /opt/vibebreaker/deploy/backup.sh >> /var/log/vibebreaker-backup.log 2>&1
  ```
- **Restore test:** `deploy/restore.sh /var/backups/vibebreaker/vibebreaker_<ts>.sql.gz`

## 7. Rollback Procedure
```bash
cd /opt/vibebreaker
git checkout <previous-known-good-commit>
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env.prod up -d --build
# Rebuild scanner image if backend/Dockerfile.scanner or backend/rules/ changed
sudo -u vb-worker docker build -f backend/Dockerfile.scanner -t vibebreaker-scanner:latest backend
# If schema changed, restore the pre-deploy backup with deploy/restore.sh
```
