# Fuzz targets

Coverage-guided fuzzing of the CLI's own parsers ([ADR 0008](../docs/adr/0008-coverage-guided-fuzzing.md)); the engine's parsers are fuzzed in pkinative.

| Target | Parser | Invariant beyond "a stable `E_*` refusal or nothing" |
|---|---|---|
| `argv.ts` | `parseArgs`, the registry rules, the global options | no prototype in the flag record, positionals are argv tokens, only declared flags survive |
| `config.ts` | `.pkinativerc.json` (`loadConfig`, `applyConfigDefaults`) | only `CONFIG_KEYS` come out, with their types (ADR 0007) |
| `projection.ts` | `--fields` (`selectFields`) | never throws, selects only named paths, JSON that reads back to itself |
| `wire.ts` | the ADR 0018 wire form (`toWire`) | JSON types only, deterministic, a cycle refused as one |
| `input.ts` | PEM/DER sniffing (`looksLikePem`), the hex codec | agrees with a reference reading, hex round trip |

`_contract.ts` holds the contract and `_seeds.ts` the seed corpora. `tests/tools/fuzz-targets.test.ts` runs every target over its seeds on every gate run. `.clusterfuzzlite/build.sh` bundles them for ClusterFuzzLite (`.github/workflows/fuzz.yml`).
