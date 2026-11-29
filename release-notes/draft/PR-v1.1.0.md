# release: v1.1.0 — attribute certificates, request readers, post-quantum keys

> **Branch:** `release/v1.1.0` → `main`
> **Type:** Minor release (additive: no command, flag, exit code, `E_*` class or JSON member removed or renamed)
> **Engine:** pkinative `^1.1.0`

## Summary

pkinative-cli adopts pkinative 1.1.0 whole: `acert inspect`, `acert verify-signature`, `tsp inspect-request` and `ocsp inspect-request`; the post-quantum key kinds; every bullet of the engine's 1.1.0 CHANGELOG mapped to a test or a typed waiver.
It closes issues #7–#16 and the twelve Dependabot alerts, supersedes Dependabot PRs #2, #5 and #6, and aligns CI with the engine.
Counts: 19 commands · 57 invocations · 329/329 engine exports reached · 811 tests · 100 % statements, branches, functions and lines · 61 samples.

Closes #7, closes #8, closes #9, closes #10, closes #11, closes #12, closes #13, closes #14, closes #15, closes #16.

## Changes

### Commands and flags

- New: `acert inspect`, `acert verify-signature`, `tsp inspect-request`, `ocsp inspect-request`.
- An ML-DSA private key is refused for signing by name. `--fields` omits an array path no element has (#10). The signing `--hash` choices list SHA-1 (#11). Some flags carry a registry `default`.
- `PKINATIVE_DEBUG` prints a stack only for an unexpected `E_RUNTIME` (#9). The `p12` help is corrected (#12).
- An own `__proto__` key stays a member under `--json` and `--fields`, a coverage-guided fuzzing finding.
- From the release audit:
  - every default the help states as `(default X)` is the flag's `default` in the manifest and in `docs/assets/surface.json`, the 22 limits and `chain --policy` included;
  - an encrypted ML-DSA key is refused by name from the certificate or public key the command has;
  - `tsp inspect-request` and `tsp verify --request` read PEM;
  - `cert verify-signature` and `acert verify-signature` name a refused algorithm mismatch in the remedy;
  - the help and `explain` texts say what `PKINATIVE_DEBUG`, `--summary`, `--fields`, `--allow-sha1`, `E_SECURITY` and `E_VERIFY_FAILED` mean.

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

- `tests/commands/acert.test.ts`, `tests/commands/engine-1.1.test.ts` and `tests/commands/audit-1.1.test.ts` (one test per audit finding).
- `tests/docs/choices.test.ts`, which holds the registry to the parser, and the flag defaults to the help in both directions, to `pkinative limits`, to the engine registry and to what each invocation writes.
- `tests/tools/cli-surface.test.ts`, `funding.test.ts`, `run-compat.test.ts` and `fuzz-targets.test.ts`.
- `workflows.test.ts` is extended.

### Documentation

README, SUPPORT, SECURITY, CONTRIBUTING, ROADMAP, the KNOWLEDGE_BASE, AGENT_CONTRACT, THREAT_MODEL, ADR 0008, llms.txt, the CHANGELOG and `release-notes/v1.1.0.md`.

## Independent audit

**GO** at `cb76fa8`, after a NO-GO. The ledger is `.audit/1.1.0/ledger.md` (git-ignored); the sequence was:

1. A first verifier agent found four findings, fixed in `e8022ca`.
2. The full `/release-audit` of `e8022ca` (two auditors, an agent-autonomy pass, two adversarial verifiers) returned **NO-GO**: 25 confirmed rows, one blocker and one major.
   - Blocker D-24: the agent contract said every independent flag default is in the manifest; only four were.
   - Major A-17: an encrypted ML-DSA key was not refused by name.
   - 18 minors and 5 notes: stale help lines, over-strong sentences in the release note, missing remedies, two untested behaviours.
   - What held, each reproduced with a command: no key or password in any output (348 runs), no socket, a config file never relaxes a check, the change from v1.0.0 is additive.
3. `a512901` fixed the 25 rows. An independent verifier confirmed 22, judged D-24 partial and raised eight findings (two blockers on the same claim: the surface file lacked the global defaults, the 22 limit flags had none).
4. `259f33d` fixed those. A second independent verifier confirmed them, re-ran the mutations that had passed unnoticed (all caught now), found no regression, and raised three more (one default: `chain --policy`; two on wording).
5. `cb76fa8` fixed those three. This last commit was checked by the full gate and by replaying the verifier's evidence commands, **not** by an independent agent.

Two findings belong to the engine and are issue drafts there, for the maintainer to submit: a per-algorithm capability probe for `doctor` (`../pkinative/.github/drafts/can-verify-algorithm.md`) and SLSA Build L3.

Not verifiable on this host: ML-DSA verification succeeding (Node.js 22.23.2; CI's `ci (24)` and `ci (26)` legs exercise it), the npm Trusted Publishing binding, the live GitHub ruleset, a real `publish.yml` run. Residual, minor, tracked as an issue draft for after the release (`.github/drafts/registry-default-is-the-runtime-default.md`): several defaults are literals in the command code as well as in the registry, so a value wrong in both the registry and the help is caught only for `--encoding` (12 of 13 invocations), the limits, the tolerances and `--policy`.

## Validation (what actually ran, on Windows 11 Pro 10.0.26200, Node v22.23.2)

| Command | Result |
|---|---|
| `npx tsx scripts/gate.ts` | 13 passed, 0 skipped in 137.5 s (at `5f3c81c`) |
| `npx tsx scripts/gate.ts --publish --require-all` | failed at `lint:certs`: zlint and pkilint are not installed on this host (CI installs them) |
| `npx tsx scripts/gate.ts --publish` | 14 passed, 1 skipped (`lint:certs`, zlint not found) in 152.9 s |
| `npm run test:coverage` | 811 tests, 2 skipped; 100 / 100 / 100 / 100 % |
| `npm run compat:previous` | v1.0.0 suite: 42 files, 476 passed, 12 skipped (10 allow-listed with reasons, 2 skipped by v1.0.0) |
| `npm run verify:docs` | 16 rules, 0 findings |
| `npx tsx scripts/verify-samples.ts` | 61 samples match their baseline |
| `npx tsx scripts/package-files.ts` | 11 files, exactly the manifest |
| `npx tsx scripts/smoke-install.ts` | PASS (the installed bin answers) |
| `npm ls --omit=dev --all` | `pkinative@1.1.0` alone |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| actionlint, zizmor, `reuse lint`, the ClusterFuzzLite Docker build | not run (no Python or Docker on this host): they run in CI |

## Backward compatibility

Everything is additive. Three behaviour corrections bring the code in line with what was already documented (the audit fixes add defaults to the manifest, remedies and accepted inputs, and change no class or exit code):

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
8. Submit the two issue drafts to pkinative if you agree with them: `../pkinative/.github/drafts/slsa-build-level-3.md` and `../pkinative/.github/drafts/can-verify-algorithm.md`.
9. Settings → General → Social preview: upload `docs/assets/social-preview.png` (1280×640).
10. Submit the issue draft `.github/drafts/registry-default-is-the-runtime-default.md` (the residual of the audit) if you agree with it.
11. Optional: run `/release-audit` on the final commit for a second full audit before tagging.

## Self-review checklist

- [x] Every count above was produced by a command on this branch, not typed from memory.
- [x] `git diff --stat` of the bump reads as the bump and the regenerated files, nothing else.
- [x] The release note and the CHANGELOG entry carry the same bullets.
- [x] No `Co-Authored-By` trailer and no "generated with" footer anywhere on the branch.
- [x] The audit ledger is summarised above with a fix commit for every confirmed blocker and major — or the section says PENDING and this PR is not ready to merge.
