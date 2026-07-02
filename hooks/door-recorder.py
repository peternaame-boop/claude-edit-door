#!/usr/bin/env python3
"""UserPromptSubmit hook — records the edit "door" state from the user's prompts.

The mechanic: Claude may not change any file until the user explicitly allows it.
  !go    anywhere in the prompt => door OPEN  (edits allowed)
  !stop  anywhere in the prompt => door CLOSED (edits blocked again)
  !force => arm a ONE-SHOT override (door-state/force-<sid>), consumed by
            protect-gate.py on the next protected/destructive action.

State is one file per session: ~/.claude/hooks/door-state/<session_id>.
File present = door open. File absent = door closed. The companion hook
door-gate.py (PreToolUse) checks that file before every Edit/Write and
denies the tool call while the door is closed.

The tokens are matched literally against the user's typed prompt — the model
cannot open the door itself, and no amount of "the user clearly wants this"
reasoning substitutes for the user typing !go.
"""
import os
import sys
import json
import re
import datetime

STATE_DIR = os.path.expanduser("~/.claude/hooks/door-state")


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)

    sid = data.get("session_id") or ""
    prompt = data.get("prompt") or ""
    if not sid:
        sys.exit(0)

    os.makedirs(STATE_DIR, exist_ok=True)
    door = os.path.join(STATE_DIR, sid)
    force = os.path.join(STATE_DIR, f"force-{sid}")

    has_go = re.search(r"!go(?![\w-])", prompt) is not None
    has_stop = re.search(r"!stop(?![\w-])", prompt) is not None
    has_force = re.search(r"!force(?![\w-])", prompt) is not None

    msgs = []
    if has_stop:  # stop wins over go (safer = locked)
        try:
            os.remove(door)
        except FileNotFoundError:
            pass
        msgs.append("🔒 Edits LOCKED (!stop). Type !go to unlock.")
    elif has_go:
        with open(door, "w") as f:
            f.write(datetime.datetime.now().isoformat())
        msgs.append("🔓 Edits UNLOCKED (!go). Type !stop to lock.")

    if has_force:
        with open(force, "w") as f:
            f.write(datetime.datetime.now().isoformat())
        msgs.append("⚠️ !force armed — next protected/destructive action allowed ONCE.")

    if msgs:
        print(json.dumps({"systemMessage": "  ".join(msgs)}))
    sys.exit(0)


if __name__ == "__main__":
    main()
