#!/bin/bash
# Copyright 2026 Mounir R'Quiba
# SPDX-License-Identifier: Apache-2.0
#
# Says which SHA-256 the crate must use on this processor, as the line EXPECTED_SHA256_BACKEND=<name>, that the tests read.
# The flags come from the operating system, not from the crate: the two must agree.
set -euo pipefail

has_all() { # <flags of the processor> <flag>...
  local flags=" $1 " flag
  shift
  for flag in "$@"; do
    [[ "$flags" == *" $flag "* ]] || return 1
  done
}

x86_backend() { # <flags of the processor>
  if has_all "$1" sha_ni ssse3 sse4_1; then
    echo x86-sha-ni
  elif has_all "$1" avx2 bmi1 bmi2; then
    echo x86-avx2
  else
    echo portable
  fi
}

arm_backend() { # <flags of the processor>
  if has_all "$1" sha2; then echo arm-sha2; else echo portable; fi
}

# Git's shell on Windows has /proc/cpuinfo too.
flags_of_the_processor() {
  if [ "$(uname -s)" != Darwin ]; then
    # One program alone: in a pipe, the one that reads the first line and leaves would stop the other, and that is a failure.
    grep -m 1 -E '^(flags|Features)[[:space:]]*:' /proc/cpuinfo
  elif [ "$(uname -m)" = arm64 ]; then
    if [ "$(sysctl -n hw.optional.arm.FEAT_SHA256)" = 1 ]; then echo sha2; fi
  else
    echo "expected_sha256_backend.sh: only the Macs of ARM are known here" >&2
    return 1
  fi
}

flags=$(flags_of_the_processor)
case $(uname -m) in
  arm64 | aarch64) backend=$(arm_backend "$flags") ;;
  x86_64 | amd64) backend=$(x86_backend "$flags") ;;
  *) backend=portable ;;
esac
echo "EXPECTED_SHA256_BACKEND=$backend"
