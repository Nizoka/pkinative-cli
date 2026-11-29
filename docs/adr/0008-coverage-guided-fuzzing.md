---
status: accepted
date: 2026-11-29
since: 1.1.0
supersedes: ADR 0006
---

# Coverage-guided fuzzing of the CLI's own parsers, beside the seeded campaign

## Context and Problem Statement

[ADR 0006](0006-seeded-fuzzing-not-coverage-guided.md) kept coverage-guided fuzzing in the engine: the CLI had no parser of its own beyond argv, PEM sniffing, JSON specs and its configuration file, and pkinative fuzzes DER and PEM with ClusterFuzzLite and Jazzer.js. It named its own revisit condition: "revisit if the CLI grows a parser of its own".

By 1.1.0 the CLI's own input surface is larger than that sentence assumed:
- the argv grammar of 57 invocations, with a registry that refuses unknown, repeated and aliased flags and surplus operands;
- the `.pkinativerc.json` loader, whose allow-list is a security boundary (ADR 0007), not a convenience;
- the `--fields` projection over every report;
- the ADR 0018 wire form every `--json` report goes through.

A seeded campaign explores these only as deep as its generators reach, and OpenSSF Scorecard's Fuzzing check scores it 0: it recognises ClusterFuzzLite, OSS-Fuzz and a few language fuzzers, not a vitest loop.

## Considered Options

- **Keep ADR 0006.** No infrastructure, and the engine's fuzzing covers the bytes. It leaves the CLI's own parsers explored by hand-written generators only, and Scorecard Fuzzing at 0 by design.
- **A fuzzing dependency in package.json.** Refused by ADR 0001: one runtime dependency. A dev dependency does not ship either, but Jazzer.js brings a native addon and about a hundred packages into every contributor's install for a job that runs in a container.
- **ClusterFuzzLite with Jazzer.js in a build image, as pkinative does.** The engine is pinned in an isolated package, `.clusterfuzzlite/engine/` (an exact version and its own lockfile), installed only inside the image.

## Decision Outcome

Chosen: ClusterFuzzLite with Jazzer.js, as in pkinative.

- **The targets.** `fuzz/argv.ts`, `fuzz/config.ts`, `fuzz/projection.ts`, `fuzz/wire.ts` and `fuzz/input.ts` are TypeScript that imports `src/` directly. They fuzz the CLI's own parsers and nothing of the engine. `.clusterfuzzlite/build.sh` bundles each one with esbuild into `dist/fuzz/<target>.js`, so the bundle needs no `node_modules`, and compiles it with `compile_javascript_fuzzer`.
- **The invariant.** It is the process contract: a refusal is a `CliError` with a stable `E_*` class, and anything else is a finding. That includes a `TypeError`, a `RangeError`, an `E_RUNTIME`, and a broken invariant of the parser itself:
  - the configuration file yields presentation keys only (ADR 0007);
  - the flag record has no prototype;
  - the projection selects only the paths it is given;
  - the wire form is JSON that reads back to itself.
- **The engine stays out of the manifest.** `.clusterfuzzlite/engine/package.json` names `@jazzer.js/core` at one exact version. Its `package-lock.json` pins every package by integrity. The base image is pinned by digest. Dependabot watches both, with the seven-day cooldown of every ecosystem.
- **Two halves, both kept.**
  - The seeded campaign of `tests/fuzz/fuzz.test.ts` stays the blocking half at the process boundary.
  - `tests/tools/fuzz-targets.test.ts` runs the five targets against `src/`, over their seeds (`fuzz/_seeds.ts`, derived from the registry and the fixtures) and seeded mutations of them, on every gate run.
  - `.github/workflows/fuzz.yml` explores: five minutes on a pull request, thirty minutes a week, and it is never a required check.

### Consequences

- Good: the parsers the CLI owns are explored by coverage, not only by generators, and a target that stops loading or stops reaching its parser fails the gate in seconds.
- Good: the Scorecard Fuzzing check finds ClusterFuzzLite.
- Good: the ADR 0007 boundary is held by a property, not only by examples: no file content yields a key outside `CONFIG_KEYS`.
- Bad: a container build per run, and a second lockfile to keep current.
- Neutral: corpora live in the Actions cache and can be evicted; a storage repository would keep them, and needs one the maintainer creates.
