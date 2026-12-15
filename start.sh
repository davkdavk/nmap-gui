#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v nmap >/dev/null 2>&1; then
    echo "Error: nmap is not installed or not in PATH." >&2
    echo "Install it with: sudo apt install nmap  (or your package manager)" >&2
    exit 1
fi

if ! python3 -c "import PyQt5" >/dev/null 2>&1; then
    echo "PyQt5 not found, installing..."
    python3 -m pip install -r requirements.txt --quiet
fi

if [ "$(id -u)" -eq 0 ]; then
    echo "Note: running as root gives full -sS / -O scan results."
fi

exec python3 nmap_gui.py "$@"