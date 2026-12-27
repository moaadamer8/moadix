#!/bin/bash
# Build and ad-hoc sign the checker or the signer with the hardened runtime
# (no DYLD_* injection, no debugger attach without root). The output's name says which:
#   build.sh <dir>/moadix-checker   or   build.sh <dir>/moadix-signer     (0.11, item 4)
#   build.sh <out>                      production: default (login) keychain
#   build.sh <out> --test <keychain> <pinfile> [<checker>]
#        test build: pinned test keychain and pin file;
#        skips the root-ownership check on the pin file.
#        The signer (0.11 review, points 1 and 7) also gets, fixed at build time like everything else: the checker
#        countersign runs (<checker>, default <dir of out>/moadix-checker), the owner its trusted files must have
#        (this user instead of root), the gate's operator-state folder (<dir of pinfile>/opstate) and, only if
#        MOADIX_TEST_DOCKER is set, the docker CLI path (the corpus's not-Docker-signed case).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; out="$1"; shift
prog="$(basename "$out")"
case "$prog" in
  moadix-checker) ident=com.moadix.checker ;;
  moadix-signer) ident=com.moadix.signer ;;
  *) echo "build.sh: the output must be named moadix-checker or moadix-signer" >&2; exit 2 ;;
esac
defs=()
if [[ "${1:-}" == "--test" ]]; then
  defs=(-DMOADIX_TEST "-DMOADIX_KEYCHAIN=\"$2\"" "-DMOADIX_PINFILE=\"$3\"")
  if [[ "$prog" == moadix-signer ]]; then
    chk="${4:-$(cd "$(dirname "$out")" && pwd)/moadix-checker}"
    # by its text: on a fresh dry run the pin file's folder does not exist yet, and a later build must get the same flag
    pindir="$(dirname "$3")"; [[ "$pindir" == /* ]] || pindir="$PWD/$pindir"
    defs+=("-DMOADIX_CHECKER=\"$chk\"" "-DMOADIX_OWNER_UID=$(id -u)" "-DMOADIX_OPSTATE=\"$pindir/opstate\"")
    if [[ -n "${MOADIX_TEST_DOCKER:-}" ]]; then defs+=("-DMOADIX_DOCKER=\"$MOADIX_TEST_DOCKER\""); fi
  fi
fi
cflags=(-O2 -Wall -Wextra -Wno-unused-parameter)
clang "${cflags[@]}" ${defs[@]+"${defs[@]}"} -framework Security -framework CoreFoundation \
  -o "$out" "$here/$prog.c"
codesign -s - -o runtime -f --identifier "$ident" "$out" 2>/dev/null
# 0.11 advisor review, point 3: the build's identity is its source and every flag, not its cdhash, so a new Xcode
# (a different binary from the same source) does not count as a changed program. install.sh keeps the installed
# binary while this value is unchanged, and the Keychain items it holds stay readable.
{ printf '%s\n' "$prog" "${cflags[*]}" "${defs[*]-}" "-framework Security -framework CoreFoundation" \
    "codesign -s - -o runtime --identifier $ident"; cat "$here/$prog.c"; } | /usr/bin/shasum -a 256 | cut -d' ' -f1 > "$out.build-id"
codesign -dv "$out" 2>&1 | grep -E 'Identifier|flags|CDHash'
