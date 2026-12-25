#!/bin/bash
# Build and ad-hoc sign the checker or the signer with the hardened runtime
# (no DYLD_* injection, no debugger attach without root). The output's name says which:
#   build.sh <dir>/moadix-checker   or   build.sh <dir>/moadix-signer     (0.11, item 4)
#   build.sh <out>                      production: default (login) keychain
#   build.sh <out> --test <keychain> <pinfile>
#        test build: pinned test keychain and pin file;
#        skips the root-ownership check on the pin file
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; out="$1"; shift
prog="$(basename "$out")"
case "$prog" in
  moadix-checker) ident=com.moadix.checker ;;
  moadix-signer) ident=com.moadix.signer ;;
  *) echo "build.sh: the output must be named moadix-checker or moadix-signer" >&2; exit 2 ;;
esac
defs=()
if [[ "${1:-}" == "--test" ]]; then defs=(-DMOADIX_TEST "-DMOADIX_KEYCHAIN=\"$2\"" "-DMOADIX_PINFILE=\"$3\""); fi
clang -O2 -Wall -Wextra -Wno-unused-parameter ${defs[@]+"${defs[@]}"} -framework Security -framework CoreFoundation \
  -o "$out" "$here/$prog.c"
codesign -s - -o runtime -f --identifier "$ident" "$out" 2>/dev/null
codesign -dv "$out" 2>&1 | grep -E 'Identifier|flags|CDHash'
