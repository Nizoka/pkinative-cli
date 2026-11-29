#!/bin/bash -eu
# pkinative-cli — the ClusterFuzzLite build step (ADR 0008).
#
# The targets fuzz the CLI's OWN parsers — argv, the configuration file,
# the --fields projection, the ADR 0018 wire form, the PEM/DER sniffing —
# and nothing of the engine, which pkinative fuzzes itself. They are
# TypeScript that imports src/ directly (fuzz/*.ts); esbuild, a pinned dev
# dependency, bundles each one with everything it reaches into
# dist/fuzz/<target>.js, which then needs no node_modules at all.
# tests/tools/fuzz-targets.test.ts runs the same files against src/ on every
# gate run: one file, two engines, and the half that can be checked anywhere
# is checked everywhere.

cd "$SRC/pkinative-cli"

TARGETS="argv config input projection wire"

# --ignore-scripts, the same rule as every runner and every contributor
# machine (.npmrc): no dependency's lifecycle script runs while building a
# fuzzing image either. The flag after it lifts the `engine-strict=true` of
# .npmrc for this one install: the OSS-Fuzz JavaScript base image ships
# Node.js 20, below the floor in `engines`, and it is that Node.js that runs
# Jazzer.js. Nothing here is shipped: the install only feeds esbuild and tsx,
# the bundles target node20 (below), and the floor still holds every runner,
# contributor and user install.
npm ci --ignore-scripts --engine-strict=false

entries=""
for target in $TARGETS; do entries="${entries}\"fuzz/${target}.ts\","; done
node --input-type=module -e "
import { build } from 'esbuild';
await build({
  entryPoints: [${entries}],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  outdir: 'dist/fuzz',
  logLevel: 'warning',
  banner: { js: 'import { createRequire } from \"node:module\"; const require = createRequire(import.meta.url);' },
});
"

# Seed corpora from the registry and the fixtures (fuzz/_seeds.ts): a
# command line that parses, a configuration that loads, a report to project,
# a PEM header and a DER file. Starting from inputs inside the grammar beats
# rediscovering it from random bytes.
seeds="$(mktemp -d)"
npx tsx fuzz/_seeds.ts "$seeds"
for target in $TARGETS; do
  zip -j "$OUT/${target}_seed_corpus.zip" "$seeds/$target"/* >/dev/null
done

# The engine, never in the manifest. .clusterfuzzlite/engine/package.json
# names one exact version, and its package-lock.json pins every package of
# the engine's tree to a version and a sha512 integrity that `npm ci` checks
# before it unpacks anything. The project's node_modules is then replaced by
# the engine's: the bundles need nothing from it, and the OSS-Fuzz wrapper
# runs `<project>/node_modules/@jazzer.js/core/dist/cli.js`.
(cd .clusterfuzzlite/engine && npm ci --ignore-scripts)
rm -rf node_modules
mv .clusterfuzzlite/engine/node_modules node_modules

for target in $TARGETS; do
  compile_javascript_fuzzer pkinative-cli "dist/fuzz/${target}.js" --sync
done
