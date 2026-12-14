#!/bin/sh
# Installs the secret-redact hook for Claude Code (macOS).
# Usage: sh install.sh
set -eu

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.claude/hooks/secret-redact"
SETTINGS="$HOME/.claude/settings.json"

echo "==> Looking for python3"
PY="$(SECRET_REDACT_FIND_ONLY=1 sh "$SRC/run.sh")"
if [ -z "$PY" ]; then
  echo "No python3 found. Install one of these, then run this installer again:"
  echo "  - Apple Command Line Tools:  xcode-select --install"
  echo "  - Homebrew:                  brew install python"
  exit 1
fi
if ! "$PY" -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
  echo "$PY is older than Python 3.8; install a newer python3 and retry."
  exit 1
fi
echo "    using $PY ($("$PY" --version 2>&1))"

echo "==> Copying files to $DEST"
mkdir -p "$DEST/tests"
cp "$SRC/secret-redact.py" "$SRC/run.sh" "$SRC/uninstall.sh" "$SRC/settings-edit.js" "$SRC/README.md" "$DEST/"
cp "$SRC/tests/test_secret_redact.py" "$DEST/tests/"
chmod +x "$DEST/run.sh" "$DEST/uninstall.sh"

echo "==> Running self-tests"
if ! "$PY" -m unittest discover -s "$DEST/tests" >/dev/null 2>&1; then
  echo "Self-tests FAILED; not enabling the hook. Details:"
  "$PY" -m unittest discover -s "$DEST/tests" 2>&1 | tail -20
  exit 1
fi
echo "    all tests passed"

echo "==> Enabling hook in $SETTINGS"
mkdir -p "$HOME/.claude"
osascript -l JavaScript "$DEST/settings-edit.js" add "$SETTINGS" "$DEST/run.sh"

echo
echo "Done. Active in new and already-running Claude Code sessions."
echo "Uninstall any time with: sh $DEST/uninstall.sh"
