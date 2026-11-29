#!/bin/sh
# Verify an attribute certificate signature against its issuer
# Run from the repository root after `npm run build`. Expected exit: 0.
set -u
F=tests/fixtures/pki S=samples/inputs O=test-output/samples
mkdir -p "$O"
${PKINATIVE:-node dist/cli.cjs} acert verify-signature "$F"/acert.der --issuer "$F"/ed25519.crt.pem
