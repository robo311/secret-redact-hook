# secret-redact-hook

A [Claude Code](https://docs.claude.com/en/docs/claude-code) hook that masks passwords, tokens and keys in tool output **before the model sees them**. It's useful when your repos keep secrets in config files such as `values.yaml` or `.env`.

It uses pattern matching only: no AI and no network. Its only dependency is Python 3.8+.

## Install (macOS)

```sh
git clone https://github.com/robo311/secret-redact-hook.git
cd secret-redact-hook
sh install.sh
```

The installer:
1. finds a `python3` (Homebrew, or Apple's from `xcode-select --install`)
2. runs the self-tests
3. adds two hook entries to `~/.claude/settings.json`, keeping your other settings and writing a backup first

It takes effect immediately.

To uninstall: `sh ~/.claude/hooks/secret-redact/uninstall.sh`

## What it does

| In the file | What the model sees |
|---|---|
| `APP_ENV: "prod"` | Unchanged |
| `DB_PASSWORD`, `*_PASS`, `*PRIVATE*` keys | The value fully replaced by a "redacted" placeholder |
| `*_KEY`, `*_TOKEN`, `*_SECRET` keys | A placeholder that keeps only the last 4 characters |

It also catches these anywhere, whatever the key name:
- PEM private keys and JWTs
- `Bearer …` tokens
- `user:pass@` in URLs
- common token formats (`ghp_`, `glpat-`, `sk-`, `AKIA…`)

It understands YAML, `.env`, JSON, PHP arrays and `key = "value"` in code, and covers the Read, Grep, Bash and Edit/Write tools.

**Guards:**
- **Placeholder writes are blocked.** Writing a placeholder into a file is refused, so a real secret can't be overwritten with one.
- **Workarounds are blocked once.** If `python`, `node`, `base64`, `xxd` or similar is run on a config file, the first attempt is denied with a warning. Retrying the identical command is allowed, and its output is still masked.
- **It fails closed.** If the hook crashes or Python is missing, output is withheld or the tool call is blocked. Nothing passes through unmasked.

## Limits

This is a safety net, not a vault. Claude Code still reads the real file, and the hook only changes what the model sees. Some things are not caught:
- unusual key names (such as `CONN`)
- XML `<password>` elements
- deliberately scrambled output

The hook only works with Claude Code.

## Development

```sh
python3 -m unittest discover -s tests
```

Found a false positive or a missed secret? Add a case to `tests/test_secret_redact.py` and adjust the patterns in `secret-redact.py`.
