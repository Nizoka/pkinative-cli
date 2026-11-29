#!/bin/sh
# Read a time-stamp request back, as JSON
# Run from the repository root after `npm run build`. Expected exit: 0.
set -u
F=tests/fixtures/pki S=samples/inputs O=test-output/samples
mkdir -p "$O"
${PKINATIVE:-node dist/cli.cjs} tsp inspect-request "$F"/content.tsq --json
