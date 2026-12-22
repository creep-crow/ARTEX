# AGENTS.md

This file documents local setup, Git hooks, and verification commands that match `.github/workflows/ci.yml` so contributors and coding agents can validate backend Go, PostgreSQL, shell upgrade scripts, and frontend web changes before pushing.

## Prerequisites

- **Go**: Matches the version declared in `go.mod` (`go 1.26.3`).
- **PostgreSQL 16**: Required to run PostgreSQL-backed `db` and `server` test suites (not skipped).
- **Node.js 22**: Required for frontend checks, TypeScript validation, Node unit tests, and static export builds in `web/`.

## Git Hooks Setup

Install frontend dependencies and configure Husky hooks from `web/.husky` at the repository root:

```bash
cd web && npm install
```

The `web/.husky/pre-commit` hook runs from the repository root and:

- Regenerates `web/src/lib/preferences/theme.ts` from the staged index when theme preset inputs (`web/src/styles/presets/`, `web/src/app/globals.css`, `web/src/scripts/generate-theme-presets.ts`) are staged (preserving unstaged edits in `theme.ts`), and runs `lint-staged` (Biome) inside `web/` when `web/` files are staged.
- Runs `gofmt -l` and `go vet` against the staged index snapshot for staged `.go` files and their packages when Go files are staged.

## Go & PostgreSQL Verification

Start a **temporary, disposable** local PostgreSQL 16 test database matching `docker-compose.yml` and CI (bound strictly to loopback `127.0.0.1` so the container with fixed example credentials is not exposed on other host interfaces):

```bash
docker run -d --name artex-ci-pg \
  -e POSTGRES_USER=artex \
  -e POSTGRES_PASSWORD=artex \
  -e POSTGRES_DB=artex \
  -p 127.0.0.1:5432:5432 \
  --health-cmd "pg_isready -U artex -d artex" \
  --health-interval 5s \
  --health-timeout 3s \
  --health-retries 10 \
  postgres:16-alpine
```

> **Note:** This container is strictly for ephemeral local test runs. Do **not** point `ARTEX_PG_DSN` or `ARTEX_TEST_PG_DSN` at an existing development or production database, as tests create, mutate, and clean up tables and records. If `127.0.0.1:5432` is already in use by an existing local PostgreSQL instance, bind a different loopback port (for example, `-p 127.0.0.1:5433:5432`) and update the port in both `ARTEX_PG_DSN` and `ARTEX_TEST_PG_DSN` accordingly.

Wait until the container is healthy, then export `ARTEX_PG_DSN` and `ARTEX_TEST_PG_DSN` and run the exact CI commands from the repository root:

```bash
export ARTEX_PG_DSN="postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable"
export ARTEX_TEST_PG_DSN="postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  printf '%s\n' "Unformatted Go files (run gofmt -w):" >&2
  printf '%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
go test -p 1 ./...
go build ./cmd/artex
```

Notes:
- Isolated destructive auth and RBAC tests in `db/users_test.go` and `server/rbac_test.go` explicitly require `ARTEX_TEST_PG_DSN` (and intentionally never fall back to `ARTEX_PG_DSN`), so they are skipped if `ARTEX_TEST_PG_DSN` is unset.
- Run `gofmt -w .` (or `gofmt -w <file>...`) to fix Go formatting drift locally before re-running the check.
- Keep `ARTEX_REVIEW_LIVE_CONFIG` unset for standard local and CI runs so live external LLM tests (such as `server/intercept_live_test.go`) remain skipped.
- `server/webui_embed.go` gates embedded frontend assets behind `-tags embedui`, so `go build ./cmd/artex` can be run independently of `web/out`. To verify the `-tags embedui` build path locally without a full frontend export (preserving any existing `server/webui/dist` files and cleaning up only temporary files created by this command):

  ```bash
  (
    set -euo pipefail
    created_dir=0
    created_file=""
    cleanup() {
      if [ -n "$created_file" ]; then rm -f "$created_file"; fi
      if [ "$created_dir" -eq 1 ]; then rmdir server/webui/dist 2>/dev/null || true; fi
    }
    trap cleanup EXIT

    if [ ! -d server/webui/dist ]; then
      mkdir -p server/webui/dist
      created_dir=1
    fi
    if [ -z "$(find server/webui/dist -type f -print -quit)" ]; then
      created_file="$(mktemp server/webui/dist/.embedui-placeholder.XXXXXX)"
      printf '<!doctype html>\n' > "$created_file"
    fi

    go vet -tags embedui ./...
    go build -tags embedui -o /dev/null ./cmd/artex
  )
  ```

- Stop and remove the temporary container when finished: `docker rm -f artex-ci-pg`.

## Shell Upgrade Tests

Run the exact CI shell verification commands from the repository root:

```bash
bash -n scripts/migrate-data-uid_test.sh
bash -n scripts/update_test.sh
sudo ./scripts/migrate-data-uid_test.sh
sudo ./scripts/update_test.sh
```

Notes:
- Both test suites require root via `sudo` to verify real UID/GID ownership and permissions inside temporary directories (`mktemp -d`).
- `scripts/update_test.sh` uses a self-contained mock `docker` binary and does not require a live Docker daemon.

## Web Verification

Run the exact CI commands from `web/`:

```bash
cd web
npm ci
npm run check
npm run typecheck
npm test
npm run build:static
```

## Guardrails

- Do not weaken Biome rules in `web/biome.json`, disable tests, or mask non-zero exit codes.
- Keep `.github/workflows/release.yml` focused on tag-triggered releases; PR and `main` CI checks live in `.github/workflows/ci.yml`.
