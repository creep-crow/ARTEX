# AGENTS.md

Guidelines for local setup and verification in the ARTEX repository (Go backend at the repository root + Next.js frontend in `web/`).

## Git Hooks Setup

Install frontend dependencies and configure Husky hooks from `web/.husky` at the repository root:

```sh
cd web && npm install
```

The `web/.husky/pre-commit` hook runs from the repository root and:

- Regenerates theme presets and runs `lint-staged` (Biome) inside `web/` when `web/` files are staged.
- Runs `gofmt -l` and `go vet` on staged `.go` files and their packages when Go files are staged.

## Local Verification Commands

### Go (run from repository root)

```sh
gofmt -l .
go vet ./...
go test ./...
```

### Web (run from `web/`)

```sh
cd web && npm run check
cd web && node --test src/lib/*.test.mjs
cd web && npm run build:static
```
