#!/usr/bin/env bash
# Prove a Linux Foxguard binary starts and scans on the distributions we support:
# `--version` plus a scan of a tiny fixture inside each base image. Fails if any
# image cannot run it. Docker pulls the image for the host architecture, so run
# it on an arm64 runner for the arm64 binary and an x86_64 runner for x64.
#
# Usage: scripts/verify-foxguard-containers.sh <foxguard-binary>
# IMAGES overrides the list (space separated).
set -euo pipefail

bin="${1:?usage: verify-foxguard-containers.sh <foxguard-binary>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -f "$bin" ] || { echo "verify-foxguard-containers: no such file: $bin" >&2; exit 2; }
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
fixture="$root/scripts/fixtures/foxguard-smoke"
images="${IMAGES:-ubuntu:22.04 debian:12-slim amazonlinux:2023 ubuntu:24.04}"

failed=""
for image in $images; do
  echo "::group::foxguard in $image"
  # Plain images only: no package install, so the binary gets the base image's libc and nothing else.
  if docker run --rm -v "$bin:/usr/local/bin/foxguard:ro" -v "$fixture:/fixture:ro" "$image" sh -ec '
      . /etc/os-release; echo "$PRETTY_NAME, $(uname -m)"
      foxguard --version
      out="$(foxguard /fixture --format sarif 2>/tmp/err)" || rc=$?
      # Findings may exit non-zero; only a scan that ran and reported counts.
      echo "$out" | grep -q "\"ruleId\"" || { echo "scan produced no findings:"; cat /tmp/err; echo "$out" | head -c 600; exit 1; }
      echo "scan ok: $(echo "$out" | grep -o "\"ruleId\"" | wc -l) results"
    '; then
    echo "PASS $image"
  else
    echo "::error::foxguard failed in $image"
    failed="$failed $image"
  fi
  echo "::endgroup::"
done
[ -z "$failed" ] || { echo "foxguard could not run in:$failed" >&2; exit 1; }
echo "foxguard ran in every image: $images"
