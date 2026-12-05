#!/bin/bash
# MOADIX doctor (0.9.13, Amendment 4 section 9). Run by the operator in Terminal:
#
#   managed/doctor.sh
#
# One line per check (checker signature, Keychain items, managed settings, plugin version, Claude Code version),
# then a summary; exit 0 when every check is OK. It reads the INSTALLED gate's doctor and changes nothing.
set -euo pipefail
HOME_DIR="/Library/Application Support/ClaudeCode/moadix"
[[ -f "$HOME_DIR/gate/doctor.py" ]] || { echo "FAIL MOADIX is not installed at $HOME_DIR (managed/install.sh)"; exit 1; }
exec /usr/bin/python3 -I "$HOME_DIR/gate/doctor.py" "$HOME_DIR"
