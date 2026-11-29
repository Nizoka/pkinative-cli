---
name: engine-bump
description: Follow a new pkinative minor in pkinative-cli — re-vendor the registries, map the new codes and kinds, reach every new export with a command, map every CHANGELOG bullet to a test or waiver, re-pin samples and the surface. Use when the engine publishes X.Y.0 and the CLI must adopt it.
---

# Follow a pkinative minor

Inputs: the engine checkout beside this one (`../pkinative`, tag `vX.Y.0` published on npm). The engine's release note, section **Downstream integration notes**, is the worklist; read it first, and nothing else of the engine unless a step needs it.

The boundary is pkinative ADR 0024: the CLI reads and renders; it adds no reason, diagnostic or refusal of its own, and it never implements what the engine lacks (draft an issue for the engine in `../pkinative/.github/drafts/` instead).

1. **Pin and install.** `dependencies.pkinative` → `^X.Y.0`. If `npm install` fails in arborist (`edgesOut`), use `npx -y npm@11 install --ignore-scripts`, then `npm ci` must pass with the npm of `.nvmrc`.
2. **Re-vendor** byte for byte, from bash (PowerShell redirection writes CRLF):
   `git -C ../pkinative show vX.Y.0:docs/data/<n>.json > docs/data/pkinative/<n>.json` for errors, diagnostics, reasons, limits, defaults, surfaces; `docs/assets/api.frozen.json` → `docs/data/pkinative/api.frozen.json`; the CHANGELOG entry → `docs/data/pkinative/changelog-X.Y.0.md`.
3. **Type-check** (`npm run typecheck:all`): `PKI_TO_CLI` (`src/utils/pkierr.ts`) fails on a new code; a widened union (key kinds) fails where the CLI switches on it. Fix each by mapping or refusing by name.
4. **Reach every new export**: `npx vitest run tests/docs/surface.test.ts` names them. Each gets a subcommand or a flag (AGENTS.md §Architecture, the four steps), its `RUNTIME_VIA` entry, then `npm run surface:build`.
5. **Follow-through**: add `MAP_X_Y_0` and its `ENTRIES` row in `scripts/build-engine-surface.ts` — every bullet a test or a typed waiver (`LIB`, `TOOLING`, `DOCS`, `tested-upstream`); `npx tsx scripts/build-engine-surface.ts`.
6. **Fixtures** only by addition (`scripts/fixtures/make-test-pki-1.1.sh` pattern: one guarded block per new file), LF, pinned in `tests/fixtures/SHA256SUMS`, one `PROVENANCE.md` row each. Never regenerate an existing one.
7. **Derived files**: `npm run schemas:build`, `npm run docs:build`, `npm run samples:generate`, `npm run build && npx tsx scripts/verify-samples.ts --update` (only new samples and `completion` should move — say why in the release note), `npx tsx scripts/build-cli-surface.ts`.
8. **Counts** in the docs: `npx tsx scripts/verify-docs.ts` lists every stale figure; fix the prose, never the rule.
9. **Gate**: `npm run gate:fast`, then `npm run gate`. Coverage stays 100 %.

Report: the new invocations, the counts before → after, every waiver, and the gate summary (one line per step).
