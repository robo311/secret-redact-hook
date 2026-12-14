// Adds or removes the secret-redact hook entries in a Claude Code settings.json.
// Uses macOS's built-in JavaScript (osascript), so it works without python.
//
//   osascript -l JavaScript settings-edit.js add    <settings.json> <run.sh path>
//   osascript -l JavaScript settings-edit.js remove <settings.json>
//
// Only entries whose command contains "secret-redact" are touched; everything
// else in the file is kept. A timestamped backup is written before any change.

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

function isOurs(entry) {
  return (entry.hooks || []).some((h) => String(h.command || "").includes(MARK));
}

function strip(settings) {
  const hooks = settings.hooks || {};
  let removed = 0;
  for (const event of ["PreToolUse", "PostToolUse"]) {
    if (!Array.isArray(hooks[event])) continue;
    const kept = hooks[event].filter((e) => !isOurs(e));
    removed += hooks[event].length - kept.length;
    if (kept.length) hooks[event] = kept;
    else delete hooks[event];
  }
  return removed;
}

function run(argv) {
  const [action, path, runSh] = argv;
  if (!["add", "remove"].includes(action) || !path || (action === "add" && !runSh)) {
    throw new Error("usage: add <settings.json> <run.sh> | remove <settings.json>");
  }
  const original = readFile(path);
  let settings = {};
  if (original !== null && original.trim()) {
    try {
      settings = JSON.parse(original);
    } catch (e) {
      throw new Error(path + " is not valid JSON, not touching it: " + e.message);
    }
  }
  const removed = strip(settings);
  if (action === "add") {
    settings.hooks = settings.hooks || {};
    const cmd = (timeout) => ({ type: "command", command: '"' + runSh + '"', timeout });
    (settings.hooks.PreToolUse = settings.hooks.PreToolUse || []).push(
      { matcher: PRE_MATCHER, hooks: [cmd(5)] });
    (settings.hooks.PostToolUse = settings.hooks.PostToolUse || []).push(
      { matcher: POST_MATCHER, hooks: [cmd(10)] });
  } else if (removed === 0) {
    return "no secret-redact entries found in " + path;
  }
  if (settings.hooks && Object.keys(settings.hooks).length === 0) delete settings.hooks;
  if (original !== null) {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    writeFile(path + ".bak-secret-redact-" + stamp, original);
  }
  writeFile(path, JSON.stringify(settings, null, 2) + "\n");
  return (action === "add" ? "hook entries added to " : "hook entries removed from ") + path;
}
