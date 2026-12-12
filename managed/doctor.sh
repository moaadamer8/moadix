#!/bin/bash
# MOADIX doctor (0.9.13, Amendment 4 section 9). Run by the operator in Terminal:
#
#   managed/doctor.sh [--pin] [product root ...]
#
# One line per check (checker signature, Keychain items, managed settings, plugin version, Claude Code version),
# then a summary; exit 0 when every check is OK. 0.9.17: each product root given adds the line for its stack Keychain
# item (products with `stack:` only; the value is never read). It reads the INSTALLED gate's doctor and changes nothing,
# with one exception. 0.9.18 (GF-13): on a Claude Code version MOADIX has not verified, it offers to pin Claude Code
# back to the newest verified version (asked; --pin pins without asking), using the command Claude Code's docs give.
set -euo pipefail
HOME_DIR="/Library/Application Support/ClaudeCode/moadix"
[[ -f "$HOME_DIR/gate/doctor.py" ]] || { echo "FAIL MOADIX is not installed at $HOME_DIR (managed/install.sh)"; exit 1; }
exec /usr/bin/python3 -I "$HOME_DIR/gate/doctor.py" "$HOME_DIR" "$@"
