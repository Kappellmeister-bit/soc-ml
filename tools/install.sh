#!/usr/bin/env bash
set -euo pipefail

# Единственная точка входа для установки обоих компонентов.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
if [[ "${1:-}" != "--check" && "${1:-}" != "--help" && "${1:-}" != "-h" ]]; then
  if [[ ${EUID} -ne 0 ]]; then
    echo 'Установку необходимо выполнять с правами root (sudo).' >&2
    exit 2
  fi
  if ! python3 -m venv --help >/dev/null 2>&1; then
    echo 'Необходим пакет python3-venv: sudo apt-get install python3-venv' >&2
    exit 2
  fi
fi
exec python3 "$ROOT/tools/installer.py" "$@"
