# Running ARGUS with Docker Compose

`deploy/docker/compose.yaml` runs PostgreSQL 16, the API, the engine runner and the web console, with TLS on every internal hop.
It sets `ARGUS_ENV=production`, so the platform's production checks run: SQLite is refused, TLS is required, Argon2 has a cost
floor, and allowed hosts must be set.

**What was actually run (this repository, Phase 24):** the images were built and the whole stack was started from empty volumes on Docker 29.9 / Compose 5.7
(Linux x86_64). The browser end-to-end suite (`apps/web/e2e/console.e2e.mjs`, 30 checks, see below) then passed against it: account
management, audit-chain verification, case lifecycle, evidence ingest and re-verification, a real investigation over synthetic evidence
run by the containerised runner, finding review, timeline, correlation, report downloads (JSON/HTML/PDF), RTL and theme, mobile
navigation and password change. `backup.sh` ran, and its database dump restored into a scratch database. It has **not** been run under
load, on other OSes or kernels, with rootless Docker, or for long periods.

## What is not in the stack

The **sandboxed analyzer worker** (ExifTool, qpdf and The Sleuth Kit inside runc) is not included. It needs root, namespaces and
cgroups, and its isolation is the per-job container. Nesting that inside Docker would weaken the boundary it exists to provide. Run it
on a dedicated VM with `deploy/systemd/argus-worker.service`, pointed at this database as `argus_worker_svc`
(see [DEPLOYMENT.md](DEPLOYMENT.md)). Without a worker, the console and the reports list those tools as **unavailable**: nothing is
simulated. The in-process engine specialists (Linux auth logs, PCAP summary, Windows artefacts, documents, executables and so on) run in
the runner container and need no worker.

## Quick start

```sh
deploy/docker/init-secrets.sh                                   # once: random secrets in deploy/docker/secrets/ (0600, git-ignored)
docker compose -f deploy/docker/compose.yaml up -d --build
cat deploy/docker/secrets/admin_password                        # first administrator: "admin"
open http://127.0.0.1:3000                                      # sign in, change the password under "My account"
```

Then sign in as `admin` and create examiner accounts under **Users**. Administrators manage accounts and the audit chain but cannot
read case content. Examiners do the casework.

Startup order (each step must succeed before the next starts):

| Service | Kind | What it does |
|---|---|---|
| `prepare` | one-shot, root, no network | Creates the internal CA and server certificates for `db` and `api` (ECDSA P-256, kept in the `tls` volume; the CA key is discarded after issuance). Gives each service **only its own** secrets in its own sub-path of the `svc-secrets` volume, owned by that service's uid, mode 0400. |
| `db` | PostgreSQL 16 | TLS on (`ssl_min_protocol_version=TLSv1.2`), SCRAM passwords, not published on the host. |
| `migrate` | one-shot | `scripts/pg_migrate.sh` as the schema owner (ordered, sha256 drift detection), then `roles.sql` and the `grants_*.sql` files, then the login roles `argus_api_svc` (group `argus_api`), `argus_worker_svc` (`argus_worker`) and `argus_runner_svc` (`argus_worker` + `argus_runner`). Passwords reach psql through `\set` with backticks, never argv. |
| `bootstrap` | one-shot | Creates the first administrator (only while no account exists) and the runner's service account `argus-runner` (examiner, member of no case). |
| `api` | long-running | HTTPS with the internal certificate, `ARGUS_ALLOWED_HOSTS=api`, trusts `X-Forwarded-For` only from the web container (`172.30.57.10/32`). Healthcheck: `GET /readyz` with full certificate verification. |
| `runner` | long-running | Executes investigations as their requester. Healthcheck: `argus_runner status`. |
| `web` | long-running | The console (Next.js standalone), published on `127.0.0.1:3000` by default; trusts the internal CA through `NODE_EXTRA_CA_CERTS`. Healthcheck: `/api/health`. |

All ARGUS containers run as non-root (uid 10001; the web container runs as `node`), with a read-only root filesystem, `cap_drop: ALL`
and `no-new-privileges`.

## Exposing the console

The console listens on `127.0.0.1:3000` only. For any real use, put a TLS reverse proxy (nginx, Caddy, Traefik, a cloud load balancer)
in front of it and set:

| Variable (shell or `.env` next to compose.yaml) | Meaning |
|---|---|
| `ARGUS_PUBLIC_ORIGIN` | The exact origin users type, e.g. `https://argus.example.org`. State-changing requests from any other origin are refused. |
| `ARGUS_COOKIE_SECURE` | Keep `1` (default). The session cookie is then `Secure; HttpOnly; SameSite=Strict`. |
| `ARGUS_TRUST_FORWARDED_FOR` | Set to `1` only if the console is reachable **exclusively** through your proxy and that proxy appends the client address to `X-Forwarded-For`. Otherwise forged headers are dropped, and the API sees the console's address for every user. Per-account login limits still apply, but per-address limits then count all users together. |
| `ARGUS_WEB_BIND` / `ARGUS_WEB_PORT` | Host address/port to publish (default `127.0.0.1` / `3000`). |

## Images

- `deploy/docker/Dockerfile.argus`: `python:3.13-slim` with `requirements/{core,api,auth,postgres,reporting}.txt` and `psycopg-binary` at the same version as the
  `psycopg` pin (the psycopg project's wheel with libpq bundled). One image, two commands: the API (`python -m argus_api`) and the runner (`python -m argus_runner serve`).
- The `flare` build stage installs **capa 10.0.0 and FLOSS 3.2.0** (Apache-2.0) in their own virtualenv at `/opt/argus-tools/flare`. It uses
  `scripts/install_flare_tools.sh`, which pins the rules and signatures by commit and verifies them by tree hash. The image sets
  `ARGUS_CAPA_*` / `ARGUS_FLOSS_PATH`. Build with `--build-arg ARGUS_WITH_FLARE=0` to leave them out; the tools then show as unavailable.
  FLOSS emulation stays off unless you set `ARGUS_FLOSS_EMULATION=1` on the `runner` service. See [TOOL_ECOSYSTEM.md](TOOL_ECOSYSTEM.md).
- The `forensic` build stage builds **The Sleuth Kit 4.14.0 (`fls`, `icat`, `mmls`), qpdf 11.9.0 and ExifTool 13.59** with
  `scripts/build_forensic_tools.sh`. Sources are checked before use: release tarballs by sha256, ExifTool by commit and by the digest of its
  `exiftool` script, which must equal the lock's. qpdf and TSK are linked statically. ExifTool needs the full `perl`, which the runtime stage
  installs. The tools are at `/opt/argus-tools/forensic/bin`, on `PATH`. Build with `--build-arg ARGUS_WITH_FORENSIC_TOOLS=0` to leave them out;
  the adapters then report them missing. These binaries are built in the image, so they are **not** the lock machine's files and do not
  satisfy the release gate (see [RELEASE_ENVIRONMENT.md](RELEASE_ENVIRONMENT.md)). The CI job `image` builds the image and checks the
  versions and the isolation probe inside it.
- `deploy/docker/Dockerfile.web`: multi-stage `node:22-alpine` build of `apps/web`; the runtime holds only the standalone server and static assets.
- Building behind a TLS-intercepting proxy: pass its CA as a BuildKit secret. It is used only in the install steps and is never stored in a layer:
  `docker build --secret id=build_ca,src=/path/proxy-ca.pem -f deploy/docker/Dockerfile.argus -t argus:local .`
- Dependency versions are ranges in `requirements/*.txt`. For a release, generate hash-pinned lock files and install with `--require-hashes`.
  That is not done yet (see DEPLOYMENT.md §2).

## Backup and restore

```sh
deploy/docker/backup.sh            # writes deploy/docker/backups/<UTC>/ {argus.dump, data.tgz, tls.tgz, SHA256SUMS}, mode 0700/0600
```

The backup contains **evidence**. Encrypt it and store it with the same access controls as the evidence itself. The database is dumped
first, then the evidence store and anchors (`data` volume) are archived while the stack runs. For a strictly consistent pair, stop
`api` and `runner` first (`docker compose stop api runner`).

Restore (tested: the dump restores; a full volume restore is the documented procedure below, not an automated test):

1. `docker compose -f deploy/docker/compose.yaml down -v` (or use a new project name), keep `deploy/docker/secrets/`.
2. Start only `prepare db` and wait until `db` is healthy. Then: `docker compose exec -T db pg_restore -U argus_owner -d argus --no-owner --exit-on-error < argus.dump`.
3. Restore the `data` volume: `docker run --rm --user 0 -v argus_data:/data -i --entrypoint tar argus:local -C /data -xzf - < data.tgz`.
4. `docker compose up -d`. `migrate` re-applies roles and grants (roles are cluster-wide and not part of the dump); `bootstrap` does nothing because accounts exist.
5. Verify: **Audit log → Verify chain integrity** in the console, and re-verify the evidence of the cases in scope (evidence page → *Re-verify*). Compare the head of the audit chain with the last anchor (`anchors/audit.anchor`).

## Operations

- Status: `docker compose -f deploy/docker/compose.yaml ps` (every long-running service has a healthcheck). Logs: `docker compose logs -f api runner web`.
  The API logs one line per request with request id, operation, status, actor and client IP, and never tokens.
- Upgrades: rebuild the images and `up -d`. `migrate` applies new migrations exactly once and aborts if an applied migration file has changed.
- Rotating database passwords: edit the files in `deploy/docker/secrets/` and `up -d --force-recreate prepare migrate api runner`. `migrate` re-sets the login-role passwords.
- Rotating the internal CA: `docker compose down`, `docker volume rm argus_tls`, `up -d` (a new CA and certificates are issued).
- The first administrator's password lives in `deploy/docker/secrets/admin_password` until you change it in the console. After that
  the file no longer grants access. Keep it, because `prepare` expects every secret file to exist; `bootstrap` then logs that it
  cannot sign in to check the runner account, and continues.
