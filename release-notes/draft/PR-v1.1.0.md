# release: v1.1.0 — attribute certificates, request readers, post-quantum keys

> **Branch:** `release/v1.1.0` → `main`
> **Type:** Minor release (additive: no command, flag, exit code, `E_*` class or JSON member removed or renamed)
> **Engine:** pkinative `^1.1.0`

## Summary

pkinative-cli adopts pkinative 1.1.0 whole: `acert inspect`, `acert verify-signature`, `tsp inspect-request` and `ocsp inspect-request`; the post-quantum key kinds; every bullet of the engine's 1.1.0 CHANGELOG mapped to a test or a typed waiver.
It closes issues #7–#16 and the twelve Dependabot alerts, supersedes Dependabot PRs #2, #5 and #6, and aligns CI with the engine.
Counts: 19 commands · 57 invocations · 329/329 engine exports reached · 783 tests · 100 % statements, branches, functions and lines · 61 samples.

Closes #7, closes #8, closes #9, closes #10, closes #11, closes #12, closes #13, closes #14, closes #15, closes #16.

## Changes

### Commands and flags

- New: `acert inspect`, `acert verify-signature`, `tsp inspect-request`, `ocsp inspect-request`.
- An ML-DSA private key is refused for signing by name. `--fields` omits an array path no element has (#10). The signing `--hash` choices list SHA-1 (#11). Some flags carry a registry `default`.
- `PKINATIVE_DEBUG` prints a stack only for an unexpected `E_RUNTIME` (#9). The `p12` help is corrected (#12).
- An own `__proto__` key stays a member under `--json` and `--fields`, a coverage-guided fuzzing finding.

### Engine surface

- The registries are re-vendored at `v1.1.0`, and `PKI_X509_ATTRIBUTE_MALFORMED` maps to `E_PARSE`.
- `tests/regression/engine-surface.json` maps both adopted CHANGELOG entries (1.0.0: 55 bullets, 1.1.0: 37).
- `cms verify` uses the engine's new diagnostic sink.

### Tooling (scripts/)

- `scripts/lib/cli-surface.ts` and `scripts/build-cli-surface.ts` write `docs/assets/surface.json` (#16); `release-prepare` runs the writer.
- New `verify-docs` rules: `surface-sync` and `funding`. The second checks the bech32 checksum of the Bitcoin address (`scripts/lib/bech32.ts`).
- `scripts/run-compat.ts`; `check-npm-drift` also checks the GitHub Release's six files.
- `release-prepare` keeps the words of the supported-versions row.
- Fixtures are additive: `scripts/fixtures/make-test-pki-1.1.sh` (OpenSSL 4.0) and `scripts/fixtures/make-acert.ts` (hand-built DER, `node:crypto`).

### CI and repository (.github/, root)

- Blocking: `ci (26)` (and `node-current.yml` is removed), `conformance-windows`, `conformance-macos`, `compat-previous` and `runtimes`, all required in `.github/rulesets/main.json`.
- Advisory: `fuzz.yml` (ClusterFuzzLite with Jazzer.js, isolated in `.clusterfuzzlite/engine`), `mutation.yml` and `bench.yml`.
- `reuse` is pinned by hash.
- `publish.yml` (engine #14) fails when the Release is unreadable, attaches `SHA256SUMS` and reads the six files back.
- Dependabot also tracks `/.clusterfuzzlite`.
- `funding.json` is added; FUNDING.yml and `package.json` `funding` match the engine, plus Bitcoin.

### Agent layer (.claude/, AGENTS.md, governance)

- CLAUDE.md + AGENTS.md are held to 12 KiB (12 130 bytes now).
- `/engine-bump` skill.
- AGENTS.md counts and pointers are updated.

### Tests

- `tests/commands/acert.test.ts` and `tests/commands/engine-1.1.test.ts`.
- `tests/docs/choices.test.ts`, which holds the registry to the parser and states the flag defaults in the help.
- `tests/tools/cli-surface.test.ts`, `funding.test.ts`, `run-compat.test.ts` and `fuzz-targets.test.ts`.
- `workflows.test.ts` is extended.

### Documentation

README, SUPPORT, SECURITY, CONTRIBUTING, ROADMAP, the KNOWLEDGE_BASE, AGENT_CONTRACT, THREAT_MODEL, ADR 0008, llms.txt, the CHANGELOG and `release-notes/v1.1.0.md`.

## Independent audit

**GO** from an independent verifier agent, prompted from `.claude/skills/release-audit/verifier.md`, which checked 11 requirements against the code rather than against this note. It found no blocker and no major issue, and four findings, all fixed in the last commit:

1. Minor: stale engine counts in AGENT_CONTRACT.md and the KNOWLEDGE_BASE ("57 → 13", "177 type exports", "lists all 294"). They are corrected, and verify-docs now holds those phrases too.
2. Nit: the ML-DSA signing refusal now carries the engine's code for the same key, `pkiCode: PKI_CRYPTO_KEY_UNSUPPORTED`.
3. Nit: SUPPORT.md now counts the copies of the Bitcoin address correctly.
4. Minor: `errors.frozen.json` is vendored from `v1.1.0`, and a test holds `PKI_TO_CLI` to its codes.

The verifier did not check the GitHub-side ruleset, a real `publish.yml` run, or ML-DSA verification on Node.js ≥ 24.7, because this host runs 22.23.2; CI's `ci (24)` and `ci (26)` legs exercise that path. The full `/release-audit` (two auditors and a verifier) is the maintainer's to run before tagging.

## Validation (what actually ran, on Windows 11 Pro 10.0.26200, Node v22.23.2)

| Command | Result |
|---|---|
| `npx tsx scripts/gate.ts` | 13 passed, 0 skipped in 126.8 s (after the audit fixes) |
| `npx tsx scripts/gate.ts --publish --require-all` | failed at `lint:certs`: zlint and pkilint are not installed on this host (CI installs them) |
| `npx tsx scripts/gate.ts --publish` | 14 passed, 1 skipped (`lint:certs`, zlint not found) in 153.9 s |
| `npm run test:coverage` | 783 tests, 2 skipped; 100 / 100 / 100 / 100 % |
| `npm run compat:previous` | v1.0.0 suite: 42 files, 476 passed, 12 skipped (10 allow-listed with reasons, 2 skipped by v1.0.0) |
| `npm run verify:docs` | 15 rules, 0 findings |
| `npx tsx scripts/verify-samples.ts` | 61 samples match their baseline |
| `npx tsx scripts/package-files.ts` | 11 files, exactly the manifest |
| `npx tsx scripts/smoke-install.ts` | PASS (the installed bin answers) |
| `npm ls --omit=dev --all` | `pkinative@1.1.0` alone |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| actionlint, zizmor, `reuse lint`, the ClusterFuzzLite Docker build | not run (no Python or Docker on this host): they run in CI |

## Backward compatibility

Everything is additive. Three behaviour corrections bring the code in line with what was already documented:

- `PKINATIVE_DEBUG` prints a stack only for an unexpected `E_RUNTIME` (#9).
- `--fields` omits an array path no element has (#10).
- The manifest lists SHA-1 for the signing `--hash` (#11).

The ten tests of v1.0.0 that follow the old behaviour are listed with reasons in `tests/compat/allow-1.0.0.json`.

## Out of scope (tracked in ROADMAP.md)

SLSA Build L3, which the engine moves to first. An issue draft for the engine is at `../pkinative/.github/drafts/slsa-build-level-3.md`, for the maintainer to submit.

## Human-in-the-loop — steps for the maintainer

1. Squash-merge to `main` with the title `release: v1.1.0 — attribute certificates, request readers, post-quantum keys`, once the required checks are green.
2. Re-import `.github/rulesets/main.json`: it now requires `ci (26)`, `compat-previous`, `runtimes`, `conformance-windows` and `conformance-macos`.
3. Publish the GitHub Release: title `v1.1.0 — attribute certificates, request readers, post-quantum keys`, body `release-notes/v1.1.0.md`, new tag `v1.1.0` on the merge commit. If the tag is made on another day than 2026-11-29, change the date in CHANGELOG.md, CITATION.cff, the release note and `docs/assets/surface.json` (`npx tsx scripts/build-cli-surface.ts --date YYYY-MM-DD`) first.
4. Approve the `npm-publish` environment; `publish.yml` then publishes and attests. Afterwards `npm view pkinative-cli version` names 1.1.0, the Release carries six files and `npx tsx scripts/check-npm-drift.ts` is clean.
5. Dependabot PRs #2, #5 and #6 are superseded by this branch; close any that do not close themselves.
6. Code scanning (Scorecard):
   - `Vulnerabilities` closes with the Dependabot alerts.
   - `Fuzzing` closes once `fuzz.yml` has run on `main`.
   - Dismiss `PinnedDependencies` (`publish.yml`, the `npm install pkinative-cli@${VERSION}` step) as "won't fix" with this justification: "Post-publication verification: installs the version just published into a throwaway project so that `npm audit signatures` can check the registry signatures; Scorecard accepts only `npm ci`, which needs a lockfile this project cannot have. The engine carries the same dismissal."
   - `BranchProtection` and `CodeReview` follow from the imported ruleset (a single maintainer cannot reach a full score).
   - `Maintained` scores once the repository is 90 days old.
   - `CIIBestPractices` needs an OpenSSF Best Practices badge (bestpractices.dev; SECURITY.md, CONTRIBUTING.md and the CI already answer the criteria).
   - `SecurityPolicy`: SECURITY.md has a private reporting route and an e-mail address; re-check its score after the merge.
7. Repository topics (Settings → About): `pki`, `x509`, `cli`, `cryptography`, `certificates`, `ocsp`, `crl`, `cms`, `pkcs12`, `rfc5280`, `post-quantum`, `ml-dsa`, `attribute-certificate`, `zero-dependency`, `typescript`, `ai-agents`, `offline`, `openssl-alternative`.
8. Submit the SLSA L3 issue draft to pkinative (`../pkinative/.github/drafts/slsa-build-level-3.md`) if you agree with it.

## Self-review checklist

- [x] Every count above was produced by a command on this branch, not typed from memory.
- [x] `git diff --stat` of the bump reads as the bump and the regenerated files, nothing else.
- [x] The release note and the CHANGELOG entry carry the same bullets.
- [x] No `Co-Authored-By` trailer and no "generated with" footer anywhere on the branch.
- [x] The audit ledger is summarised above with a fix commit for every confirmed blocker and major — or the section says PENDING and this PR is not ready to merge.
