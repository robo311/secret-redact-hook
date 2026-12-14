// Edits a Claude Code settings.json for secret-redact. Uses macOS's built-in
// JavaScript (osascript), so it works without python.
//
//   osascript -l JavaScript settings-edit.js add         <settings.json> <run.sh path>
//   osascript -l JavaScript settings-edit.js remove      <settings.json>
//   osascript -l JavaScript settings-edit.js deny-add    <settings.json> <record.json> <rule>...
//   osascript -l JavaScript settings-edit.js deny-remove <settings.json> <record.json>
//
// add/remove only touch hook entries whose command contains "secret-redact".
// deny-add only adds rules that are missing and records which ones it added in
// <record.json>; deny-remove removes exactly those, so deny rules the user had
// before are never touched. Everything else in the file is kept, and a
// timestamped backup is written before any change.

ObjC.import("Foundation");

const MARK = "secret-redact";
const PRE_MATCHER = "Read|Grep|Bash|Edit|Write|MultiEdit|NotebookEdit";
const POST_MATCHER = "Read|Grep|Bash|Edit|MultiEdit|Write|NotebookEdit";

function readFile(path) {
  const s = $.NSString.stringWithContentsOfFileEncodingError(path, $.NSUTF8StringEncoding, null);
  return s.isNil() ? null : s.js;
}

function writeFile(path, text) {
  const ok = $(text).writeToFileAtomicallyEncodingError(path, true, $.NSUTF8StringEncoding, null);
  if (!ok) throw new Error("could not write " + path);
}

function loadJson(path, what) {
  const text = readFile(path);
  if (text === null || !text.trim()) return { text, data: {} };
  try {
    return { text, data: JSON.parse(text) };
  } catch (e) {
    throw new Error(path + " is not valid JSON, not touching it (" + what + "): " + e.message);
  }
}

function saveSettings(path, original, settings) {
  if (original !== null) {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    writeFile(path + ".bak-secret-redact-" + stamp, original);
  }
  writeFile(path, JSON.stringify(settings, null, 2) + "\n");
}

function isOurs(entry) {
  return (entry.hooks || []).some((h) => String(h.command || "").includes(MARK));
}

function stripHooks(settings) {
  const hooks = settings.hooks || {};
  let removed = 0;
  for (const event of ["PreToolUse", "PostToolUse"]) {
    if (!Array.isArray(hooks[event])) continue;
    const kept = hooks[event].filter((e) => !isOurs(e));
    removed += hooks[event].length - kept.length;
    if (kept.length) hooks[event] = kept;
    else delete hooks[event];
  }
  if (settings.hooks && Object.keys(settings.hooks).length === 0) delete settings.hooks;
  return removed;
}

function addHooks(path, runSh) {
  const { text, data } = loadJson(path, "settings");
  stripHooks(data);
  data.hooks = data.hooks || {};
  const cmd = (timeout) => ({ type: "command", command: '"' + runSh + '"', timeout });
  (data.hooks.PreToolUse = data.hooks.PreToolUse || []).push({ matcher: PRE_MATCHER, hooks: [cmd(5)] });
  (data.hooks.PostToolUse = data.hooks.PostToolUse || []).push({ matcher: POST_MATCHER, hooks: [cmd(10)] });
  saveSettings(path, text, data);
  return "hook entries added to " + path;
}

function removeHooks(path) {
  const { text, data } = loadJson(path, "settings");
  if (stripHooks(data) === 0) return "no secret-redact hook entries in " + path;
  saveSettings(path, text, data);
  return "hook entries removed from " + path;
}

function denyAdd(path, recordPath, rules) {
  const { text, data } = loadJson(path, "settings");
  const record = loadJson(recordPath, "record").data;
  const recorded = Array.isArray(record.added) ? record.added : [];
  data.permissions = data.permissions || {};
  const deny = (data.permissions.deny = data.permissions.deny || []);
  const added = rules.filter((r) => !deny.includes(r));
  if (added.length === 0) return "all .env deny rules were already present";
  deny.push(...added);
  saveSettings(path, text, data);
  writeFile(recordPath, JSON.stringify({ added: [...new Set([...recorded, ...added])] }, null, 2) + "\n");
  return "added deny rules: " + added.join(", ");
}

function denyRemove(path, recordPath) {
  const recorded = loadJson(recordPath, "record").data.added || [];
  if (recorded.length === 0) return "no deny rules were added by secret-redact";
  const { text, data } = loadJson(path, "settings");
  const deny = (data.permissions && data.permissions.deny) || [];
  const kept = deny.filter((r) => !recorded.includes(r));
  if (kept.length === deny.length) return "recorded deny rules not found in " + path;
  data.permissions.deny = kept;
  if (kept.length === 0) delete data.permissions.deny;
  if (Object.keys(data.permissions).length === 0) delete data.permissions;
  saveSettings(path, text, data);
  return "removed deny rules: " + recorded.filter((r) => deny.includes(r)).join(", ");
}

function run(argv) {
  const [action, path, ...rest] = argv;
  if (action === "add" && path && rest[0]) return addHooks(path, rest[0]);
  if (action === "remove" && path) return removeHooks(path);
  if (action === "deny-add" && path && rest.length >= 2) return denyAdd(path, rest[0], rest.slice(1));
  if (action === "deny-remove" && path && rest[0]) return denyRemove(path, rest[0]);
  throw new Error("usage: add <settings> <run.sh> | remove <settings> | " +
                  "deny-add <settings> <record> <rule>... | deny-remove <settings> <record>");
}
