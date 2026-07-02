#!/usr/bin/env python3
"""PreToolUse hook — blocks Edit/Write/MultiEdit while the edit "door" is closed.

Door open = the file ~/.claude/hooks/door-state/<session_id> exists (created
when the user types !go, removed when they type !stop — see door-recorder.py).

Why it works even in bypass-permissions mode: PreToolUse hooks still fire and
can deny tool calls when permission prompts are disabled. So you keep a hard
edit gate without living with constant prompts.

Note: "don't edit a file you haven't read" is enforced natively by Claude Code,
so this hook doesn't re-check it. It does exactly one thing: no edits without
the user's explicit !go.

Fails OPEN-but-LOUD on internal error — a buggy guard must never lock the user
out of their own workflow; it warns instead.
"""
import os
import sys
import json

STATE_DIR = os.path.expanduser("~/.claude/hooks/door-state")
GATED = {"Edit", "Write", "MultiEdit"}


def allow():
    sys.exit(0)


def deny(reason):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
    sys.exit(0)


def main():
    try:
        data = json.load(sys.stdin)
        tool = data.get("tool_name", "")
        if tool not in GATED:
            allow()

        sid = data.get("session_id") or ""
        if not sid:
            print(json.dumps({"systemMessage": "⚠️ door-gate: no session_id, allowing edit."}))
            allow()

        if os.path.exists(os.path.join(STATE_DIR, sid)):
            allow()  # door open

        fp = (data.get("tool_input") or {}).get("file_path", "this file")
        deny(
            "🔒 Edits are LOCKED — the user hasn't given the go for this work.\n"
            f"Blocked editing: {fp}\n"
            "Ask the user to type !go to unlock edits, then proceed. [door-gate]"
        )
    except SystemExit:
        raise
    except Exception as e:  # fail open but loud
        print(json.dumps({"systemMessage": f"⚠️ door-gate errored ({e}); allowing edit. Fix the hook."}))
        sys.exit(0)


if __name__ == "__main__":
    main()
