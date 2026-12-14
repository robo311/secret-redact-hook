"""Tests for ~/.claude/hooks/secret-redact.py. All secrets here are fake.

Run: /opt/homebrew/bin/python3 -m unittest discover -s ~/.claude/hooks/tests
"""

import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HOOK = Path(__file__).resolve().parent.parent / "secret-redact.py"
spec = importlib.util.spec_from_file_location("secret_redact", HOOK)
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)

TOKEN = "tok_9f8e7d6c5b4a3210WXYZ"          # last4 WXYZ
APIKEY = "ak-1234567890abcdefQRST"           # last4 QRST
SECRET = "s3cr3t-value-long-enoughLMNO"     # last4 LMNO
PASSWORD = "hunter2-fake-pass"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"

YAML = f"""app:
  .env:
    APP_ENV: "prod"
    APP_DEBUG: false
    DB_HOST: db.internal
    DB_PASSWORD: "{PASSWORD}"
    REDIS_PASS: {PASSWORD}
    API_TOKEN: "{TOKEN}"
    STRIPE_API_KEY: {APIKEY}
    APP_SECRET: '{SECRET}'
    KEYCLOAK_URL: https://auth.example.test
    JWT_PUBLIC_KEY: /etc/jwt/public.pem
    EMPTY_PASSWORD: ""
    FROM_ENV_SECRET: "%env(APP_SECRET)%"
    TEMPLATED_TOKEN: "{{{{ .Values.token }}}}"
    DATABASE_URL: "mysql://app:{PASSWORD}@db:3306/app"
    JWT_PRIVATE_KEY: |
      -----BEGIN RSA PRIVATE KEY-----
      MIIEowIBAAKCAQEAfakefakefakefake
      -----END RSA PRIVATE KEY-----
    AFTER_BLOCK: visible
"""


def redact(text, **kw):
    return sr.redact_text(text, **kw)[0]


class KeyRules(unittest.TestCase):
    def setUp(self):
        self.out = redact(YAML)

    def test_non_secret_values_stay_visible(self):
        for s in ['APP_ENV: "prod"', "APP_DEBUG: false", "DB_HOST: db.internal",
                  "KEYCLOAK_URL: https://auth.example.test",
                  "JWT_PUBLIC_KEY: /etc/jwt/public.pem", "AFTER_BLOCK: visible"]:
            self.assertIn(s, self.out)

    def test_passwords_fully_masked(self):
        self.assertNotIn(PASSWORD, self.out)
        self.assertIn('DB_PASSWORD: "<redacted>"', self.out)
        self.assertIn("REDIS_PASS: <redacted>", self.out)

    def test_keys_tokens_secrets_show_last4(self):
        self.assertIn('API_TOKEN: "<redacted:…WXYZ>"', self.out)
        self.assertIn("STRIPE_API_KEY: <redacted:…QRST>", self.out)
        self.assertIn("APP_SECRET: '<redacted:…LMNO>'", self.out)
        for v in (TOKEN, APIKEY, SECRET):
            self.assertNotIn(v, self.out)

    def test_short_partial_value_fully_masked(self):
        self.assertEqual(redact("API_KEY: abc123"), "API_KEY: <redacted>")

    def test_references_and_empty_values_untouched(self):
        self.assertIn('EMPTY_PASSWORD: ""', self.out)
        self.assertIn('FROM_ENV_SECRET: "%env(APP_SECRET)%"', self.out)
        self.assertIn('TEMPLATED_TOKEN: "{{ .Values.token }}"', self.out)

    def test_url_credentials_masked(self):
        self.assertIn('"mysql://app:<redacted>@db:3306/app"', self.out)

    def test_private_key_block_masked_line_count_kept(self):
        self.assertNotIn("MIIEowIBAAKCAQEAfakefakefakefake", self.out)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", self.out)
        self.assertEqual(len(self.out.splitlines()), len(YAML.splitlines()))

    def test_lowercase_and_camelcase_keys(self):
        out = redact(f"database:\n  password: {PASSWORD}\n  clientSecret: \"{SECRET}\"\n")
        self.assertNotIn(PASSWORD, out)
        self.assertNotIn(SECRET, out)

    def test_env_file_form(self):
        out = redact(f"export DB_PASSWORD={PASSWORD}\nAPI_KEY=\"{APIKEY}\"\nAPP_ENV=prod\n")
        self.assertNotIn(PASSWORD, out)
        self.assertNotIn(APIKEY, out)
        self.assertIn("APP_ENV=prod", out)

    def test_grep_prefixed_lines(self):
        out = redact(f"config/app.yaml:6:    DB_PASSWORD: \"{PASSWORD}\"\nconfig/app.yaml-7-    APP_ENV: prod")
        self.assertNotIn(PASSWORD, out)
        self.assertIn("APP_ENV: prod", out)

    def test_json_and_php_quoted(self):
        out = redact(f'{{"api_token": "{TOKEN}", "name": "x"}}\n\'password\' => \'{PASSWORD}\',')
        self.assertNotIn(TOKEN, out)
        self.assertNotIn(PASSWORD, out)
        self.assertIn('"name": "x"', out)


class CodeIsNotMangled(unittest.TestCase):
    def test_code_identifiers_untouched(self):
        code = ("password: string;\n"
                "  token: accessToken,\n"
                "$password = $request->get('password');\n"
                "const API_KEY = process.env.API_KEY;\n"
                "PASSWORD_HASH = hash(password)\n")
        self.assertEqual(redact(code), code)

    def test_code_identifiers_named_like_keys(self):
        # Constants, cache prefixes, Vue :key bindings and i18n keys are not secrets.
        code = ("private const CACHE_KEY_PREFIX = 'user_sessions_';\n"
                "public const STALE_KEY_PREFIX = 'cache:sessions:last:';\n"
                "public const AUTH_MISSING_TOKEN = 'AUTH_MISSING_TOKEN';\n"
                '<ListItem v-for="item in items" :key="item.id.toString()">\n'
                '<TableCell v-for="col in columns" :key="col">\n'
                '{ id: SECTION.overview, labelKey: "page.sections.overview", visible: true },\n'
                'tooltipKey: "status.badge.offline",\n'
                '- `storage-key="users-table"` on every list table\n')
        self.assertEqual(redact(code), code)

    def test_column_keys_slugs_and_hostnames(self):
        # Bare `key:` props, slugs with short numbers, and hostnames that contain
        # "-sk-" (e.g. a country code) must not be mistaken for credentials.
        text = ('{ key: "name", label: t("table.columnName") },\n'
                '{ key: "size_mm3", align: "right" },\n'
                'storage-key="report-table-v2"\n'
                'DB_HOST: "shop-sk-stage-db01.db.example.com"\n'
                'REDIS_HOST: "app-cache-sk-stage-master.svc.cluster.local"\n')
        self.assertEqual(redact(text), text)

    def test_uuid_and_real_sk_keys_still_redacted(self):
        uuid = "550e8400-e29b-41d4-a716-446655440000"
        sk = "sk-ant-api03-AbCdEf0123456789GhIjKl"
        out = redact(f'API_KEY: "{uuid}"\nOPENAI: {sk}\n')
        self.assertNotIn(uuid, out)
        self.assertNotIn(sk, out)

    def test_random_looking_values_still_redacted_in_code(self):
        out = redact(f"const apiKey = '{APIKEY}';\n$config['secret'] = \"{SECRET}\";\n")
        self.assertNotIn(APIKEY, out)
        self.assertNotIn(SECRET, out)


class ValueShapes(unittest.TestCase):
    def test_jwt_anywhere(self):
        out = redact(f"curl -H 'X: {JWT}'")
        self.assertNotIn(JWT, out)
        self.assertIn("<redacted:…", out)

    def test_bearer_and_known_prefixes(self):
        gh = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        aws = "AKIA" + "ABCDEFGHIJKLMNOP"
        out = redact(f"Authorization: Bearer {TOKEN}\n{gh}\n{aws}")
        for v in (TOKEN, gh, aws):
            self.assertNotIn(v, out)

    def test_escaped_pem_in_json(self):
        pem = "-----BEGIN PRIVATE KEY-----\\nMIIfake\\n-----END PRIVATE KEY-----"
        out = redact(json.dumps({"k": pem}))
        self.assertNotIn("MIIfake", out)


class KnownValues(unittest.TestCase):
    def test_bare_value_redacted_when_known(self):
        out = redact(f"{PASSWORD}\n", known={PASSWORD: "full"})
        self.assertNotIn(PASSWORD, out)

    def test_base64_of_known_value_redacted(self):
        b64 = base64.b64encode(PASSWORD.encode()).decode()
        out = redact(f"{b64}\n", known={PASSWORD: "full"})
        self.assertNotIn(b64, out)

    def test_secret_values_extracted_from_files_in_command(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "values.yaml")
            p.write_text(YAML)
            known = sr.known_values_from_command(f"yq '.app' {p.name}", d)
            self.assertEqual(known.get(PASSWORD), "full")
            self.assertIn(TOKEN, known)
            self.assertNotIn("prod", known)


def run_hook(payload, state_dir):
    env = dict(os.environ, SECRET_REDACT_STATE_DIR=state_dir)
    p = subprocess.run([sys.executable, "-I", str(HOOK)], input=json.dumps(payload),
                       capture_output=True, text=True, env=env)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr


class HookIO(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, tool, response, tool_input=None):
        return run_hook({"hook_event_name": "PostToolUse", "session_id": "s1", "cwd": self.state,
                         "tool_name": tool, "tool_input": tool_input or {},
                         "tool_response": response}, self.state)

    def pre(self, tool, tool_input):
        return run_hook({"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": self.state,
                         "tool_name": tool, "tool_input": tool_input}, self.state)

    def test_read_output_replaced_with_context(self):
        rc, out, _ = self.post("Read", {"type": "text", "file": {"filePath": "/x/v.yaml", "content": YAML}})
        hso = out["hookSpecificOutput"]
        self.assertNotIn(PASSWORD, json.dumps(hso["updatedToolOutput"]))
        self.assertEqual(hso["updatedToolOutput"]["file"]["filePath"], "/x/v.yaml")
        self.assertIn("redact", hso["additionalContext"])

    def test_clean_output_left_alone(self):
        rc, out, _ = self.post("Bash", {"stdout": "hello", "stderr": ""})
        self.assertEqual(rc, 0)
        self.assertIsNone(out)

    def test_value_seen_once_is_redacted_later_bare(self):
        self.post("Read", {"type": "text", "file": {"filePath": "/x/v.yaml", "content": YAML}})
        rc, out, _ = self.post("Bash", {"stdout": f"{PASSWORD}\n", "stderr": ""})
        self.assertNotIn(PASSWORD, json.dumps(out))

    def test_state_does_not_store_plaintext(self):
        self.post("Read", {"type": "text", "file": {"filePath": "/x/v.yaml", "content": YAML}})
        blob = "".join(p.read_text() for p in Path(self.state).rglob("*.json"))
        self.assertTrue(blob)
        self.assertNotIn(PASSWORD, blob)

    def test_write_guard_blocks_placeholders(self):
        for tool, ti in [("Edit", {"file_path": "/a", "old_string": "x", "new_string": "K: <redacted>"}),
                         ("Write", {"file_path": "/a", "content": "K: <redacted:…WXYZ>"}),
                         ("MultiEdit", {"file_path": "/a", "edits": [{"old_string": "a", "new_string": "<redacted>"}]}),
                         ("Edit", {"file_path": "/a", "old_string": "K: <redacted>", "new_string": "K: 1"}),
                         ("Bash", {"command": "sed -i 's/x/<redacted>/' a.yaml"})]:
            rc, out, _ = self.pre(tool, ti)
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny", tool)

    def test_normal_edit_allowed(self):
        rc, out, _ = self.pre("Edit", {"file_path": "/a", "old_string": "x", "new_string": "y"})
        self.assertIsNone(out)

    def test_bypass_gate_denies_first_then_allows_identical_retry(self):
        cmd = "python3 -c \"print(open('config/values.yaml').read())\""
        rc, out, _ = self.pre("Bash", {"command": cmd})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("run the identical command again", out["hookSpecificOutput"]["permissionDecisionReason"])
        rc, out, _ = self.pre("Bash", {"command": cmd})
        self.assertIsNone(out)

    def test_gate_ignores_harmless_commands(self):
        for cmd in ["cat values.yaml", "grep -n KEY a.yaml", "python3 manage.py test", "base64 --help"]:
            rc, out, _ = self.pre("Bash", {"command": cmd})
            self.assertIsNone(out, cmd)

    def test_gate_catches_encoders(self):
        rc, out, _ = self.pre("Bash", {"command": "base64 < .env.prod"})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
