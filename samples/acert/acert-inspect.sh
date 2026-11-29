#!/bin/sh
# Decode an RFC 5755 attribute certificate
# Run from the repository root after `npm run build`. Expected exit: 0.
set -u
F=tests/fixtures/pki S=samples/inputs O=test-output/samples
mkdir -p "$O"
${PKINATIVE:-node dist/cli.cjs} acert inspect "$F"/acert.pem
