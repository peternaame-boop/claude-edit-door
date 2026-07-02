#!/usr/bin/env bash
# Installs the door mechanic: copies the three hooks to ~/.claude/hooks/ and
# merges the hook entries into ~/.claude/settings.json (backup written first,
# idempotent — existing entries are skipped).
#
# Run it yourself in a terminal:  bash install.sh
set -euo pipefail

SRC="$(cd "$(dirname "$0")/hooks" && pwd)"
H="$HOME/.claude/hooks"
mkdir -p "$H"

cp -v "$SRC/door-recorder.py" "$SRC/door-gate.py" "$SRC/protect-gate.py" "$H/"

python3 - <<'EOF'
import json, os, shutil, datetime
p = os.path.expanduser("~/.claude/settings.json")
if os.path.exists(p):
    bak = p + ".bak-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    shutil.copy(p, bak)
    print(f"backup: {bak}")
    cfg = json.load(open(p))
else:
    cfg = {}

hooks = cfg.setdefault("hooks", {})

def ensure(event, matcher, cmd):
    lst = hooks.setdefault(event, [])
    for e in lst:
        if any(h.get("command") == cmd for h in e.get("hooks", [])):
            if matcher is not None and e.get("matcher") != matcher:
                e["matcher"] = matcher  # upgrade path (e.g. door-gate gained Bash)
                print(f"matcher: {event} -> {cmd} updated to {matcher}")
            else:
                print(f"exists:  {event} -> {cmd}")
            return
    entry = {"hooks": [{"type": "command", "command": cmd, "timeout": 10}]}
    if matcher is not None:
        entry["matcher"] = matcher
    lst.append(entry)
    print(f"added:   {event} -> {cmd}")

ensure("PreToolUse", "Edit|Write|MultiEdit|Bash", "python3 ~/.claude/hooks/door-gate.py")
ensure("PreToolUse", "Edit|Write|MultiEdit|Bash", "python3 ~/.claude/hooks/protect-gate.py")
ensure("UserPromptSubmit", None, "python3 ~/.claude/hooks/door-recorder.py")

json.dump(cfg, open(p, "w"), indent=2)
print("settings.json updated")
EOF

echo
echo "Installed. Start a NEW Claude Code session, then verify with: bash test.sh"
