#!/bin/sh
# Removes the secret-redact hook from Claude Code. Works without python.
# Usage: sh ~/.claude/hooks/secret-redact/uninstall.sh
set -eu

DEST="$HOME/.claude/hooks/secret-redact"
SETTINGS="$HOME/.claude/settings.json"
EDITOR_JS="$(cd "$(dirname "$0")" && pwd)/settings-edit.js"
[ -f "$EDITOR_JS" ] || EDITOR_JS="$DEST/settings-edit.js"

if [ -f "$SETTINGS" ]; then
  # Copy the editor out first: it lives inside the folder deleted below.
  TMP_JS="$(mktemp -t secret-redact-edit).js"
  cp "$EDITOR_JS" "$TMP_JS"
  osascript -l JavaScript "$TMP_JS" remove "$SETTINGS"
  rm -f "$TMP_JS"
fi

rm -rf "$DEST" "$HOME/.claude/hooks/state/secret-redact"
echo "secret-redact removed."
