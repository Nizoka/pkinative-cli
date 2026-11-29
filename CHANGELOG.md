# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).
The `0.0.1` on npm is an empty name reservation, never a release.

## [Unreleased]

## [1.1.0] – 2026-11-29

The whole of [pkinative 1.1.0](https://github.com/Nizoka/pkinative/releases/tag/v1.1.0) on the command line: attribute certificates, the two request readers and the post-quantum key kinds. Additive: no command, flag, exit code or JSON member removed or renamed.

### Added

- **feat(acert):** `acert inspect` reads an RFC 5755 attribute certificate (holder, issuer, validity, the §4.4 attributes, the AC extensions; the profile as `PKI_DIAG_AC_*` diagnostics) and `acert verify-signature --issuer` checks its signature. No `acert verify`: RFC 5755 §5 validation is not implemented by the engine (its ADR 0028), so not by the CLI.
- **feat(tsp, ocsp):** `tsp inspect-request` and `ocsp inspect-request` read a time-stamp request (RFC 3161 §2.4.1) and an OCSP request (RFC 6960 §4.1, the RFC 9654 nonce) back; an OCSP request's signature is shown, never verified.
- **feat(keys):** the post-quantum kinds — ML-DSA-44/65/87, twelve SLH-DSA sets, ML-KEM-512/768/1024 — in every report and in the report schemas (the engine classifies SLH-DSA and ML-KEM public keys; a private key of those is `unknown`); ML-DSA signatures verified where the host's Web Crypto verifies them (`E_UNSUPPORTED`, `PKI_CRYPTO_KEY_UNSUPPORTED` elsewhere, never a false negative).
- **feat(schema):** a flag's default, when the help states it as a fixed value, is in the registry, the manifest (`default`) and `docs/assets/surface.json`.
- **feat(release):** `docs/assets/surface.json`, the release's command surface in the engine's satellite surface contract (lists, structured manifest, counts, delta, ledger), written by `release-prepare` and held by the `surface-sync` rule ([#16](https://github.com/Nizoka/pkinative-cli/issues/16)).
- **feat(funding):** GitHub Sponsors and a Plika licence, as the engine, plus a Bitcoin address, in `.github/FUNDING.yml`, `package.json` (`npm fund`), README.md, SUPPORT.md and a `funding.json` manifest; the `funding` rule holds the copies equal and checks the bech32 checksum ([#14](https://github.com/Nizoka/pkinative-cli/issues/14)).

### Changed

- **chore(engine):** pkinative `^1.1.0`; its registries re-vendored at `v1.1.0` (58 error codes, 111 diagnostics); `PKI_X509_ATTRIBUTE_MALFORMED` mapped to `E_PARSE`; 329 of 329 exports reached; every bullet of the engine's 1.1.0 CHANGELOG mapped to a test or a typed waiver ([#15](https://github.com/Nizoka/pkinative-cli/issues/15)).
- **refactor(cms):** `cms verify` hands the engine's new diagnostic sink of `verifySignedData` the warnings `--strict` escalates, instead of parsing the SignedData twice; `--strict` stays `E_CHECK_FAILED`.
- **feat(signer):** an ML-DSA private key given to a signing command is refused by name (`E_UNSUPPORTED`), where engine 1.1.0 alone would have asked for an RSA scheme; an encrypted one is refused from the certificate or public key the command has.
- **chore(package):** `engines.node` written `^22.22.2 || ^24.14.1 || ^25.8.2 || >=26.0.0` (the same versions); the author's address is `hello@pkinative.dev`; keywords for attribute certificates, post-quantum algorithms and agents.
- **chore(build):** the `dist/cli.cjs` budget moves from 480 to 544 KiB: 506 KiB (about 113 KB gzip) with pkinative 1.1.0 and four more report schemas (`docs/data/budgets.json`).
- **chore(agents):** CLAUDE.md and AGENTS.md held to 12 KiB (from 16 KiB, as the engine); the `/engine-bump` skill is the procedure for the next engine minor.
- **test(samples):** four new pinned samples (`acert-inspect`, `acert-verify-signature`, `ocsp-inspect-request`, `tsp-inspect-request`, 61 in all); `completion` re-pinned because the scripts complete `acert`.

### Fixed

- **fix(cli):** `PKINATIVE_DEBUG=1` prints a stack for an unexpected `E_RUNTIME` only, as documented ([#9](https://github.com/Nizoka/pkinative-cli/issues/9)).
- **fix(fields):** `--fields` omits an array path no element has, instead of an array of `null` ([#10](https://github.com/Nizoka/pkinative-cli/issues/10)).
- **fix(schema):** the signing `--hash` choices list SHA-1, which the parser accepts under `--allow-sha1`; a test holds the registry to the parser ([#11](https://github.com/Nizoka/pkinative-cli/issues/11)).
- **fix(p12):** the help states what `open`, `bags` and `verify-mac` return for an RFC 7292 Appendix B MAC, and that `open` exits 2 for an RSA key without `--rsa-scheme` ([#12](https://github.com/Nizoka/pkinative-cli/issues/12)).
- **fix(wire):** an own `__proto__` key in a report (a Map key, parsed JSON) stays a member under `--json` and `--fields` instead of replacing the object's prototype; found by the new coverage-guided wire target.
- **fix(schema):** `pkinative schema errors` names the engine it vendors (it said 1.0.0).
- **fix(schema):** every default the help states as a fixed value, written `(default X)`, is the flag's `default` in the registry, the manifest and `docs/assets/surface.json` (`structured.flagDefaults`, global flags under `global.`): `--pem-mode`, `--max-content-size`, the twenty-two `--max-*` limits, `--encoding` per invocation, `--at`, the `--policy` of `chain` (anyPolicy), `--separator`, `--signer-index`, `--content-type`, `--signing-time`, `--stale-tolerance`, `--future-tolerance` and the `--hash` of `ocsp request` and `ocsp cert-id`. A test holds every `(default X)` to the registry and back; the limits are held to `pkinative limits`, the tolerances to the engine's registry, the `--encoding` of twelve of the thirteen artefact invocations to what each writes (release audit D-24).
- **fix(signer):** an encrypted ML-DSA key is refused by name too, from the certificate or public key the command has (`cms sign --cert`, `cert create`, `csr create`), before a password is asked. Without one, the `--key-type` remedy says an ML-DSA key has no type; a key inside a PKCS#12 file is refused by the reason `PKI_REASON_PKCS12_KEY_UNSUPPORTED` (release audit A-17).
- **fix(tsp):** `tsp inspect-request` and `tsp verify --request` read a PEM request, which `tsp request --encoding pem` writes (release audit D-08).
- **fix(verify-signature):** `cert verify-signature` and `acert verify-signature` name a refused outer and signed algorithm mismatch in the remedy; `acert inspect` points a public-key certificate or a request at `cert inspect` and `csr inspect` (release audit D-04, D-05).
- **fix(help):** the help says what `PKINATIVE_DEBUG`, `--summary`, `--fields` and `--allow-sha1` do, and names the ML-DSA refusal where a signing key is described; `schema` quotes the number of `PKI_*` mappings from the table; `explain E_SECURITY` and `explain E_VERIFY_FAILED` say which SHA-1 case is `E_USAGE` and what `PKI_REASON_SIGNATURE_NOT_CHECKED` means (release audit D-06, D-14, D-16, D-18, D-20, D-25).
- **docs:** the `chain verify` failure example says `crls[0]` ([#7](https://github.com/Nizoka/pkinative-cli/issues/7)); "57 invocations" says what it counts ([#8](https://github.com/Nizoka/pkinative-cli/issues/8)); the `PKI_TO_CLI` section counts add up ([#13](https://github.com/Nizoka/pkinative-cli/issues/13)).
- **docs:** `CITATION.cff` names the project's site, `https://pkinative.dev` (it said `pdfnative.dev`); `security@pkinative.dev` is the second private reporting channel in SECURITY.md, `security.txt` and `SECURITY-INSIGHTS.yml`, as for the engine. The `assets` rule of `verify-docs` holds the site and both addresses.
- **chore(assets):** a README demo (`docs/assets/demo.gif`, rendered by `npm run demo:gif` from the built CLI, ported from the engine's generator: same window, theme and dependency-free GIF encoder) and a GitHub social preview (`docs/assets/social-preview.svg` and `.png`, 1280×640, the engine's design and charter); the `assets` rule pins the SVG hash, the PNG size and the GIF budget.
- **fix(tooling):** `release-prepare` keeps the words after the ✅ of the supported-versions row; `verify-docs` ignores the git-ignored issue drafts.

### Security

- **chore(deps-dev):** vitest and @vitest/coverage-v8 4.1.12 (@vitest/mocker 4.1.12) and vite 8.4.0 close Dependabot alerts 1–8 (GHSA-xp26-3454-mjgp, GHSA-qxg6-89mg-rqv8, GHSA-587h-7wmj-h5pm and the other vite advisories); pyasn1 0.6.5 in the Python lint pin closes alerts 9–12; GitHub Actions moved to their current pinned releases. All development-only: the published package has one dependency, pkinative.

### CI

- **ci:** Node.js 26 is a blocking line (`ci (26)` required); `node-current.yml` removed.
- **ci:** `conformance-windows` and `conformance-macos` run the OpenSSL interop and built-binary suites on Windows and macOS (required); `runtimes` is now required.
- **ci:** `compat-previous` (required) runs the v1.0.0 test suite against the current sources and build, minus `tests/compat/allow-1.0.0.json`.
- **ci:** coverage-guided fuzzing of the CLI's own parsers with ClusterFuzzLite and Jazzer.js (`fuzz.yml`, five targets in `fuzz/`; [ADR 0008](docs/adr/0008-coverage-guided-fuzzing.md) supersedes ADR 0006).
- **ci:** advisory `mutation.yml` (the `src/` files a pull request changes) and `bench.yml` (cold start of `dist/cli.cjs`).
- **ci:** `reuse lint` installs reuse and its dependencies pinned by file hash (`scripts/data/reuse-requirements.txt`).
- **ci:** `publish.yml` attaches a `SHA256SUMS` of the release files, fails when the GitHub Release cannot be read, and reads the six files back, checking the served tarball against the build digest (pkinative #14); the weekly npm-drift check holds the Release to those six files.

## [1.0.0] – 2026-10-08

The first release: the whole of [pkinative 1.0.0](https://github.com/Nizoka/pkinative/releases/tag/v1.0.0) on the command line, offline, under one `--json` contract.

### Added

- **feat(encodings):** `pem` (decode, encode, strict or lax), `oid` (name, encode, decode, validate, list), `fingerprint` (SHA-1/256/384/512, Web Crypto or pure TypeScript, RFC 5280 key identifiers, SHAKE256) and `asn1` (an `asn1parse`-style tree, typed reads at a node path, DER re-encoding, and DER from a JSON node spec).
- **feat(cert):** `cert inspect`, `create` from a JSON spec (verified under its issuer before it is written), `encode` for every X.509 building block, `decode-extension`, `verify-signature`, `check-name`, `match-name` and `check-purpose`; `csr inspect`, `create` and `verify`.
- **feat(chain):** `chain verify` (path building, signatures, RFC 5280 validation, server name, purposes, policy inputs, CRL and OCSP revocation in one verdict), `chain build` and `chain validate`.
- **feat(revocation):** `crl inspect`, `find`, `verify-signature` and `check` (with a delta CRL); `ocsp request`, `cert-id`, `inspect`, `verify-signature` and `check` (CA or authorised delegate).
- **feat(signatures):** `cms sign` (attached, detached or from a digest; ESS signing-certificate-v2 and algorithm protection), `verify`, `inspect`, `verify-signer`, `add-attribute` and `add-timestamp`; `tsp request`, `inspect` and `verify`.
- **feat(keys):** `key inspect` and `check` for PKCS#8, encrypted or not; `p12 inspect`, `verify-mac`, `bags` and `open` (PBES2 and PBMAC1). Signers come from `--key` or `--p12`; the algorithm follows the key, and RSA needs `--rsa-scheme pkcs1|pss`.
- **feat(meta):** `doctor` (Node.js security floor, engine, Web Crypto capabilities), `limits` (the 22 bounds and their `--max-*` flags), `explain` (13 `E_*` classes, 57 `PKI_*` codes, 43 reasons, 97 diagnostics), `schema` (manifest, catalogues and JSON Schemas, draft 2020-12, including the `--json` report and `--summary` shape of every invocation, generated from the types and held to every sample) and `completion` (bash, zsh, fish, PowerShell: commands and subcommands after global flags, flags, the values of enumerated flags such as `--format text|json` under every spelling (`-f`), paths after a file flag (PowerShell included) and the shell names after `completion`; the `completion` sample re-pinned for it).
- **feat(core):** the process contract — the artefact or report on stdout, one JSON envelope on stderr under `--json`, exit 0/1/2 and 130/143 on a signal; pkinative's `PKI_*` code carried verbatim beside the CLI class; reports in pkinative's ADR 0018 wire form; `--fields`, `--summary` and `--pretty`; `.pkinativerc.json` presentation defaults.

### Security

- **feat(security):** passwords come from `--password-file`, `--password-stdin` or `PKINATIVE_PASSWORD` only; `--password` and its aliases are refused before any command runs (CWE-214).
- **feat(security):** key and PKCS#12 reports are built from an allow-list; no report contains a private key byte, and signing keys are imported non-extractable (CWE-312).
- **feat(security):** outputs are created exclusively, refusing an existing path, a symbolic link included; `--overwrite` replaces it atomically through a temporary file and a rename, never through the link; a file being written is removed on SIGINT or SIGTERM (CWE-59, CWE-367).
- **fix(cms):** `cms add-timestamp` verifies that the token stamps the signer's signature value before it writes anything: a token over the content is `E_INPUT` with `PKI_REASON_TSP_IMPRINT_MISMATCH` and the recipe as `remedy`; the `cms-add-timestamp` sample now demonstrates that refusal (exit 1) and is re-pinned.
- **fix(encodings):** `--label` is registered wherever `--encoding pem` is advertised (`oid encode`, `asn1 decode --reencode`, `cert encode`, `ocsp request`, `ocsp cert-id`, `tsp request`), so the PEM form the help names can be produced (the `completion` sample is re-pinned: it now lists `--label` there); `--pem-mode lax` is described as what it is (whitespace, line length, headers) and a missing base64 padding is refused in both modes, with a remedy that says so.
- **fix(cli):** `--strict` escalates a warning that a verify or check report collects (`tsp verify`, `chain verify`, `crl check`, `ocsp check`), not only one raised while parsing: the engine escalates at parse only, so the CLI now does it before any report is written; `tsp inspect --strict` surfaces the strict refusal instead of the auto-detection message.
- **fix(errors):** the SHA-1 refusal carries `--allow-sha1` as `remedy`; `cert decode-extension` has a remedy of its own instead of `cert inspect --raw-extensions`; `chain verify --summary` names `explored` and `signatureVerifications` in its generated schema.
- **feat(security):** every pkinative bound is reachable through a `--max-*` flag and every input is capped before it is read (CWE-400, CWE-770).
- **feat(security):** the parser enforces the registry: an alias is its flag (`-i` obeys every rule of `--input`, `-f` and `-q` beat a config file), and a single-value flag given twice, a switch given twice, a flag under both its names, a surplus argument, an argument beside `--input` or `--path` (or a code beside `explain --list`), `--password-stdin=<value>` and a date that does not exist are `E_USAGE` (never echoed), so no verdict depends on the order or the spelling of the flags; a password is never read from stdin when an input is.
- **fix(p12):** `p12 open --certs-out` writes nothing from a file that did not open; `p12 verify-mac` on a file without a MAC is a verdict (exit 1) that asks for no password, not a usage error; a wrong password is `E_PASSWORD` with the same remedy in every `p12` subcommand; the argument typed after `--password-stdin` is never echoed, whatever it starts with (unless it is a known flag or an existing path), nor is an unknown short-flag token, and `-o -` beside `--password-stdin` is stdout, not a second reader of stdin; legacy PKCS#12 is `E_SECURITY` everywhere with the two-step OpenSSL conversion as `remedy`; a `--p12` signer obeys the same `--rsa-scheme`, `--salt-length` and `--hash` rules as `--key`, and passes `--salt-length` through.
- **fix(cert):** `cert create`, `csr create` and `cert encode` specs are closed objects, as `schema cert-spec` and `cert-encode-spec` declare them: an unknown member, a non-boolean `critical` and a malformed instant and a serial number below 1 are `E_INPUT`; `cert encode extensions` refuses `"subjectKeyIdentifier": true`, which has no key to hash; `cert encode signature-algorithm` refuses `--spec`; `pem decode` refuses `--output` without `--index` instead of dropping it.
- **fix(errors):** remedies name CLI flags only (`--allow-unverified-integrity`, `--allow-trailing`, `--max-<limit>` for `PKI_LIMIT_EXCEEDED`) and the command that failed; a legacy-encrypted PKCS#8 key gets the `openssl pkcs8 -topk8 -v2 aes-256-cbc` re-encryption, a legacy PKCS#12 the two-step conversion; `detail.limit` names every bound as `pkinative limits` does, with `detail.flag` beside it; `chain` envelopes carry `signaturesChecked`; `chain verify --ocsp-nonce` takes 1–32 octets like `ocsp`; `ocsp` nonces are bounded to 1–32 octets (RFC 8954) with their own message; a fixed cap (the 64 KiB password) offers no fake flag; inputs are read only from regular files, bounded through the descriptor, and read to the end when one call returns less.
- **feat(security):** `.pkinativerc.json` is presentation only: an allow-list of nine keys, every other key, a value of the wrong type and a section that names no subcommand refused, so a file planted in a repository can never change an input, a trust anchor, the validation time, a tolerance, a bound or where output is written — it may choose a report format or an artefact encoding, and `strict` only tightens; the applied file is named in the envelope ([ADR 0007](docs/adr/0007-configuration-is-presentation-only.md); CWE-15, CWE-807).
- **feat(security):** no network access, no key generation, no PKCS#8 or PKCS#12 writer, no legacy PKCS#12 scheme and no default RSA scheme — the engine's refusals, kept ([ADR 0004](docs/adr/0004-offline-and-inherited-refusals.md)).

### Tests and conformance

- **test(surface):** each of pkinative's 294 exports is traced to the command that reaches it (`docs/data/core-exports.json`); each of the 55 bullets of the engine's 1.0.0 CHANGELOG is mapped to a test or a typed waiver (`tests/regression/engine-surface.json`).
- **test(proofs):** library parity for the JSON reports, the built binary driven end to end, seeded fuzzing of argv and hostile inputs, and OpenSSL 3 reading and verifying what the CLI writes.
- **test(lint):** zlint v3.7.2 and DigiCert pkilint lint every certificate `cert create` writes — CA and leaf, ECDSA, RSA PKCS#1, RSA-PSS and Ed25519 — with no error and every warning reviewed (`scripts/data/lint-waivers.json`); required by `conformance.yml` and the publish gate.
- **test(mutation):** `npm run mutate` (ported from pkinative) mutates every module of `src/` and requires each mutant killed or argued equivalent in `scripts/data/mutation-equivalents.json`.
- **test(regression):** one pinned sample per subcommand (`doctor` excepted: it reports on the host), run against the built CLI (`samples/`, `.sh` and `.ps1`).
- 100 % statement, branch, function and line coverage.
- **feat(verify-docs):** `eol-lf` holds every tracked text blob to LF from the index (`git ls-files --eol`); `agents` holds `settings.json`, the guard hook (`node --check`) and `ai-governance.json` to one another, with every human-in-the-loop family denied once per shell tool and the hook wired through `$CLAUDE_PROJECT_DIR`; `agent-budget` caps what every session loads (CLAUDE.md and AGENTS.md ≤ 120 lines, 16 KiB always loaded, every rule scoped); `prose-language` holds the docs to English — the rules pdfnative-cli carries, with the same thresholds.
- **ci(windows):** `REQUIRE_PWSH=1` on every CI leg and in `conformance.yml`: the PowerShell completion suite fails when `pwsh` is missing instead of skipping.
- **chore(package):** the package declares a `bin` and no `main`, so `require('pkinative-cli')` fails instead of running the CLI; `publint` runs in `check:package`.

### Documentation

- **docs:** README, `docs/KNOWLEDGE_BASE.md`, `docs/AGENT_CONTRACT.md`, `docs/THREAT_MODEL.md`, seven ADRs, `SECURITY.md` with the release verification commands, and the agent layer (`AGENTS.md`, `.github/instructions/`, `.claude/`).
- **docs:** the `cert create` defaults (a random 127-bit serial, `notBefore` now, 365 days) in the help, the knowledge base and `schema cert-spec`; the `cert encode signature-algorithm --key` usage line; what `chain build` prints and why; `--version` described exactly; `--version --json` and `--help --json` named as the two invocations that write no envelope.

[Unreleased]: https://github.com/Nizoka/pkinative-cli/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Nizoka/pkinative-cli/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Nizoka/pkinative-cli/releases/tag/v1.0.0
