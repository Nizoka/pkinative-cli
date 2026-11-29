# pkinative-cli — the ClusterFuzzLite build image (ADR 0008).
#
# Jazzer.js is installed HERE and never in package.json: the one-runtime-
# dependency rule (ADR 0001) is a property of what `npm install pkinative-cli`
# puts in a user's tree, and an engine that lives only inside a build image
# cannot reach it. The `one runtime dependency` assertion of
# tests/tools/workflows.test.ts keeps that true from the other side.
#
# The base image is pinned by digest, like every action in .github/workflows,
# and is the one pkinative's .clusterfuzzlite/Dockerfile pins. Dependabot's
# docker ecosystem watches this file; resolve a digest by hand with:
#   curl -sI -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
#     https://gcr.io/v2/oss-fuzz-base/base-builder-javascript/manifests/ubuntu-24-04 \
#     | grep -i docker-content-digest
# The ubuntu-24-04 variant, matching `base_os_version` in project.yaml.
FROM gcr.io/oss-fuzz-base/base-builder-javascript:ubuntu-24-04@sha256:f0b73db0ffe73dde2faad91933ccb415bb41177e4aa8d6ec064c9f75e3cad75f

# ClusterFuzzLite validates SANITIZER against address, memory, undefined and
# coverage, and OSS-Fuzz's `compile` refuses every sanitizer but none and
# coverage for JavaScript: no value passes both and still fuzzes. The workflow
# passes `address`, which ClusterFuzzLite accepts, and this wrapper builds with
# `none`, the mode OSS-Fuzz documents for Jazzer.js. Nothing native is
# instrumented either way: the targets are pure JavaScript.
RUN mv /usr/local/bin/compile /usr/local/bin/compile-oss-fuzz \
    && printf '#!/bin/bash -eu\nexport SANITIZER=none\nexec /usr/local/bin/compile-oss-fuzz "$@"\n' > /usr/local/bin/compile \
    && chmod +x /usr/local/bin/compile

COPY . $SRC/pkinative-cli
COPY .clusterfuzzlite/build.sh $SRC/build.sh
WORKDIR $SRC/pkinative-cli
