#!/usr/bin/env bash
set -euo pipefail

MIN_PYTHON="3.10"

# Locate a suitable Python interpreter.
PYTHON=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        if "$candidate" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
            PYTHON="$candidate"
            break
        fi
    fi
done

if [ -z "$PYTHON" ]; then
    echo "Error: Python >= ${MIN_PYTHON} is required but was not found." >&2
    echo "Install Python from https://www.python.org/downloads/ and re-run." >&2
    exit 1
fi

echo "Using $($PYTHON --version)"

INSTALL_DIR="${HOME}/.local/share/trproof"
VENV_DIR="${INSTALL_DIR}/venv"
BIN_DIR="${HOME}/.local/bin"

mkdir -p "${INSTALL_DIR}" "${BIN_DIR}"

# Prefer pipx when available for an isolated install.
if command -v pipx >/dev/null 2>&1; then
    echo "Installing trproof with pipx..."
    pipx install --force trproof
else
    echo "Creating isolated virtual environment at ${VENV_DIR}..."
    if [ ! -d "${VENV_DIR}" ]; then
        "$PYTHON" -m venv "${VENV_DIR}"
    fi
    "${VENV_DIR}/bin/python" -m pip install --upgrade --no-cache-dir pip
    "${VENV_DIR}/bin/python" -m pip install --upgrade --no-cache-dir trproof

    # Symlink console scripts into ~/.local/bin.
    for script in trproof trproof-verify; do
        if [ -f "${VENV_DIR}/bin/${script}" ]; then
            ln -sf "${VENV_DIR}/bin/${script}" "${BIN_DIR}/${script}"
        fi
    done
fi

# Ensure ~/.local/bin is on PATH (advisory).
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        echo "Note: ${BIN_DIR} is not on your PATH. Add it to your shell profile:" >&2
        echo "  export PATH=\"${BIN_DIR}:\$PATH\"" >&2
        ;;
esac

echo ""
echo "TrProof installed successfully."
echo "Usage:"
echo "  trproof scan --mock --yes"
echo "  trproof scan --ad --ldap dc01.corp.local -u audit-reader"
echo "  trproof scan --entra --tenant-id <tenant-id>"
echo "  trproof-verify report.json"