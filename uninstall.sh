#!/bin/sh
# Removes the secret-redact hook from Claude Code, plus any .env deny rules the
# installer added (rules you had before are left alone). Works without python.
# Usage: sh ~/.claude/hooks/secret-redact/uninstall.sh
set -eu

DEST="$HOME/.claude/hooks/secret-redact"
SETTINGS="$HOME/.claude/settings.json"
EDITOR_JS="$(cd "$(dirname "$0")" && pwd)/settings-edit.js"
[ -f "$EDITOR_JS" ] || EDITOR_JS="$DEST/settings-edit.js"

if [ -f "$SETTINGS" ]; then
  # Copy the editor out first: it lives inside the folder deleted below.
  TMP_DIR="$(mktemp -d)"
  cp "$EDITOR_JS" "$TMP_DIR/settings-edit.js"
  osascript -l JavaScript "$TMP_DIR/settings-edit.js" remove "$SETTINGS"
  if [ -f "$DEST/added-deny-rules.json" ]; then
    osascript -l JavaScript "$TMP_DIR/settings-edit.js" deny-remove "$SETTINGS" "$DEST/added-deny-rules.json"
  fi
  rm -rf "$TMP_DIR"
fi

rm -rf "$DEST" "$HOME/.claude/hooks/state/secret-redact"
echo "secret-redact removed."
