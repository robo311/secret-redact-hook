# secret-redact-hook

A [Claude Code](https://docs.claude.com/en/docs/claude-code) hook that masks passwords, tokens and keys in tool output **before the model sees them**. It's useful when your repos keep secrets in config files such as `values.yaml` or `.env`.

It uses pattern matching only: no AI and no network. Its only dependency is Python 3.8+.

## Install (macOS)

```sh
git clone https://github.com/robo311/secret-redact-hook.git
cd secret-redact-hook
sh install.sh
```

The installer first explains what it will do, then asks two questions:
1. **Install the redaction hook?** It finds a `python3` (Homebrew, or Apple's from `xcode-select --install`), runs the self-tests, and adds two hook entries to `~/.claude/settings.json`. Your other settings are kept and a backup is written first.
2. **Hard-block `.env` files? (optional)** This adds Claude Code permission deny rules for `.env`, `.env.local`, `.env.prod`, `.env.production` and `.env.stage` at any folder depth, so Claude can't read or edit them at all. Templates such as `.env.example` stay readable.

It takes effect immediately.

For scripted setups, skip the questions with `sh install.sh --yes`, and add `--block-env` to include the `.env` block.

To uninstall: `sh ~/.claude/hooks/secret-redact/uninstall.sh`. This removes the hook and only the deny rules the installer added; rules you already had are kept.

## What it does

| In the file | What the model sees |
|---|---|
| `APP_ENV: "prod"` | Unchanged |
| `DB_PASSWORD`, `*_PASS`, `*PRIVATE*` keys | The value fully replaced by a "redacted" placeholder |
| `*COOKIE*`, `*MNEMONIC*` keys, or a `user:pass` value | The value fully replaced |
| `*_KEY`, `*_TOKEN`, `*_SECRET`, `*AUTH*`, `*SIGNING*`, `*HMAC*`, `*SEED*`, `*PIN*`, `*OTP*` keys | A placeholder that keeps only the last 4 characters, if the value looks like a credential |

It also catches these anywhere, whatever the key name:
- PEM, OpenSSH and PGP private keys, and JWTs
- `Bearer …` tokens
- `user:pass@` in URLs
- every value under `data:` / `stringData:` in Kubernetes `kind: Secret` manifests
- Docker `config.json` auth
- Azure `AccountKey=` / `SharedAccessKey=` connection strings and SAS `sig=`
- `Password=` in connection strings
- Slack, Discord and Teams webhook URLs
- common token formats: GitHub, GitLab, OpenAI/Anthropic `sk-`, AWS, Google, Stripe, Slack, npm, SendGrid, Hugging Face, Shopify, Docker Hub, DigitalOcean, Atlassian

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
