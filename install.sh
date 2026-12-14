#!/bin/sh
# Installs the secret-redact hook for Claude Code (macOS).
#
#   sh install.sh                     interactive: explains, then asks
#   sh install.sh --yes               install the hook without questions
#   sh install.sh --yes --block-env   ...and also hard-block .env files
set -eu

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.claude/hooks/secret-redact"
SETTINGS="$HOME/.claude/settings.json"
ENV_FILES=".env .env.local .env.prod .env.production .env.stage"

YES=0
BLOCK_ENV=""
for arg in "$@"; do
  case "$arg" in
    -y|--yes) YES=1 ;;
    --block-env) BLOCK_ENV=1 ;;
    --no-block-env) BLOCK_ENV=0 ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg (see --help)"; exit 1 ;;
  esac
done

# ask "question" default(y|n) -> returns 0 for yes. Enter takes the default;
# end of input (no answer at all) always counts as "no".
ask() {
  if [ "$2" = y ]; then hint="[Y/n]"; else hint="[y/N]"; fi
  printf '%s %s ' "$1" "$hint"
  if ! read -r answer; then echo; return 1; fi
  case "${answer:-$2}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

cat <<EOF
secret-redact for Claude Code
=============================
This will install a hook that masks passwords, tokens and keys in Claude's
tool output (Read, Grep, Bash, Edit/Write) before the model sees them.

  - files are copied to   $DEST
  - two hook entries are added to   $SETTINGS
    (a backup is made first; your other settings are kept)
  - needs python3 3.8+; no network access, no AI

EOF

if [ "$YES" != 1 ] && [ ! -t 0 ]; then
  echo "Not running in a terminal, so nothing was changed."
  echo "Run it in a terminal, or pass --yes (and optionally --block-env)."
  exit 1
fi

if [ "$YES" != 1 ] && ! ask "Install the redaction hook?" y; then
  echo "Nothing changed."
  exit 0
fi

if [ -z "$BLOCK_ENV" ]; then
  BLOCK_ENV=0
  if [ "$YES" != 1 ]; then
    echo
    echo "Optional: hard-block Claude from reading or editing these files entirely"
    echo "(any folder depth), using Claude Code's own permission deny rules:"
    for f in $ENV_FILES; do echo "    $f"; done
    echo "Templates such as .env.example stay readable. Values in other .env*"
    echo "files are still masked by the hook."
    if ask "Add the .env hard block?" n; then BLOCK_ENV=1; fi
  fi
fi
echo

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
osascript -l JavaScript "$DEST/settings-edit.js" add "$SETTINGS" "$DEST/run.sh" | sed 's/^/    /'

if [ "$BLOCK_ENV" = 1 ]; then
  echo "==> Adding .env hard block"
  set --
  for f in $ENV_FILES; do set -- "$@" "Read(**/$f)" "Edit(**/$f)"; done
  osascript -l JavaScript "$DEST/settings-edit.js" deny-add "$SETTINGS" "$DEST/added-deny-rules.json" "$@" | sed 's/^/    /'
fi

echo
echo "Done. Active in new and already-running Claude Code sessions."
echo "Uninstall any time with: sh $DEST/uninstall.sh"
