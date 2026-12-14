#!/bin/sh
# secret-redact launcher: finds a python3 and runs the hook.
# If no python3 exists, it fails CLOSED for PreToolUse (blocks the tool call with
# instructions) so Claude never silently reads files without redaction.
#
# SECRET_REDACT_PYTHON=/path/to/python3  forces a specific interpreter.
# SECRET_REDACT_FIND_ONLY=1              prints the chosen python and exits (installer).

DIR="$(cd "$(dirname "$0")" && pwd)"

find_python() {
  if [ -n "${SECRET_REDACT_PYTHON:-}" ]; then
    [ -x "$SECRET_REDACT_PYTHON" ] && echo "$SECRET_REDACT_PYTHON"
    return
  fi
  for p in /opt/homebrew/bin/python3 /usr/local/bin/python3; do
    if [ -x "$p" ]; then echo "$p"; return; fi
  done
  # Apple's /usr/bin/python3 is only a stub (it pops an install dialog) unless
  # the Xcode Command Line Tools are installed, so check for those first.
  if [ -x /usr/bin/python3 ] && /usr/bin/xcode-select -p >/dev/null 2>&1; then
    echo /usr/bin/python3; return
  fi
  p="$(command -v python3 2>/dev/null)"
  if [ -n "$p" ] && [ "$p" != /usr/bin/python3 ]; then echo "$p"; fi
}

PY="$(find_python)"

if [ "${SECRET_REDACT_FIND_ONLY:-}" = 1 ]; then
  [ -n "$PY" ] && echo "$PY"
  exit 0
fi

if [ -n "$PY" ]; then
  exec "$PY" -I "$DIR/secret-redact.py"
fi

INPUT="$(cat)"
MSG="secret-redact hook is installed but no python3 was found, so secret values cannot be masked. Ask the user to install Apple Command Line Tools (run: xcode-select --install) or Homebrew python3, or to remove the hook with: sh ~/.claude/hooks/secret-redact/uninstall.sh"
case "$INPUT" in
  *'"hook_event_name":"PreToolUse"'*|*'"hook_event_name": "PreToolUse"'*)
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$MSG"
    ;;
  *)
    echo "$MSG" >&2
    ;;
esac
exit 0
