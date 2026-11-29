# Roadmap

pkinative-cli follows its engine. A pkinative minor that adds exports, codes or diagnostics is adopted by a CLI minor that reaches them ([CONTRIBUTING.md §Bumping the engine](CONTRIBUTING.md#bumping-the-engine)); the CLI does not grow capabilities the engine does not have.

## 1.0.0 — the whole engine, offline

- [x] Every runtime export of pkinative 1.0.0 reached by a command, proven by the surface matrix, each `via` held to the command's code
- [x] The process contract: stdout artefact, stderr envelope, exit 0/1/2, 130/143; the registry enforced (single values, operands)
- [x] A JSON Schema, generated from the types and held to every sample, for every report, `--summary` shape and envelope field
- [x] Secrets never on argv and never in output; the configuration file presentation only ([ADR 0007](docs/adr/0007-configuration-is-presentation-only.md))
- [x] Samples per subcommand, library parity, seeded fuzzing, OpenSSL interop, linted certificates (zlint, pkilint), mutation testing
- [x] Completion for bash, zsh, fish and PowerShell, values included
- [x] Publication from CI only: Trusted Publishing, provenance, SBOMs, Sigstore attestation

## 1.0.x — maintenance

- [x] Make the Node.js 26 run blocking once Node.js 26 is LTS (`ci (26)`, required since 1.1.0)
- [x] Attach a `SHA256SUMS` file to each GitHub Release (1.1.0)

## 1.1.0 — pkinative 1.1.0, whole

- [x] Every export of pkinative 1.1.0 reached (329): `acert inspect`, `acert verify-signature`, `tsp inspect-request`, `ocsp inspect-request`; every CHANGELOG bullet mapped to a test or a waiver
- [x] Post-quantum key kinds reported; ML-DSA verified where the host verifies it; an ML-DSA key refused for signing by name
- [x] `docs/assets/surface.json`, the release's command surface for pkinative.dev, with flag defaults
- [x] CI as the engine's: Node.js 26 blocking, conformance on Windows and macOS, `compat-previous`, coverage-guided fuzzing of the CLI's own parsers ([ADR 0008](docs/adr/0008-coverage-guided-fuzzing.md), superseding [ADR 0006](docs/adr/0006-seeded-fuzzing-not-coverage-guided.md)), advisory mutation and bench workflows

## Later, each behind its own ADR

- Anything pkinative adds in its own minors.
- `doctor` reports which signature algorithms the host verifies (ML-DSA, Ed448), once the engine exposes a per-algorithm probe; today it has `canVerify`, `canSign` and `canDecrypt` only.
- SLSA Build Level 3: the build and its provenance moved to a trusted reusable builder the project's own workflow cannot influence ([ADR 0005](docs/adr/0005-release-integrity.md) stops at Level 2). The engine moves first (its ADR 0019 defers the same step); the CLI copies its shape in the minor after.

## Never

What the engine refuses by doctrine stays refused here: key generation, a PKCS#8 or PKCS#12 writer, legacy PKCS#12 ciphers and MACs, a default RSA scheme, and a secret on the command line.
And no network: the CLI judges the evidence it is given and never fetches it ([ADR 0004](docs/adr/0004-offline-and-inherited-refusals.md)).
