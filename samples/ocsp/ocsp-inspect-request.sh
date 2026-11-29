#!/bin/sh
# Read an OCSP request back
# Run from the repository root after `npm run build`. Expected exit: 0.
set -u
F=tests/fixtures/pki S=samples/inputs O=test-output/samples
mkdir -p "$O"
${PKINATIVE:-node dist/cli.cjs} ocsp inspect-request "$F"/leaf.ocsp-req.der
