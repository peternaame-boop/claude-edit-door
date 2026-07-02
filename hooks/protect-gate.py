#!/usr/bin/env python3
"""PreToolUse hook — blocks high-blast-radius actions regardless of the !go door.

Blocks, even when the door is open:
  - protected-file edits (.env / .git internals / secrets / keys / lockfiles)
  - destructive Bash (rm -rf / dd if= / mkfs / >/dev/sd / chmod -R 777)
  - SELF-PROTECTION: the guards can't disable themselves — edits/rm/redirect to
    ~/.claude/settings.json or ~/.claude/hooks/ are blocked.
  - PUBLIC ACTIONS: git push, gh writes (issue/pr/release/repo/gist/api
    mutations), package publishing — anything externally visible under the
    user's name.

The user's one-shot !force (door-recorder.py) overrides exactly one blocked
action, then re-arms. This gives a hard wall with a human escape hatch and
zero prompts during normal work.

Bash patterns are ANCHORED to a command position (start, or after ; && || | ( ,
and optional sudo/xargs/time) so a dangerous string merely MENTIONED in
quotes/args (e.g. grep "rm -rf", git commit -m "...rm -rf...") does NOT
false-trigger — only an actually-executed command does. Path spans use
[^|\n;&]* so a match can never cross a command separator. Best-effort
(regex, not a shell parser). Fails OPEN-but-LOUD on error.

Known tradeoffs (documented, tunable):
  - `gh api graphql -f query=...` (a read) trips the -f mutation heuristic -> !force.
  - `git push --dry-run` is gated like a real push.
"""
import os
import sys
import json
import re

STATE_DIR = os.path.expanduser("~/.claude/hooks/door-state")

# Commands containing any of these substrings are exempt from the PUBLIC gate
# only (destructive/tamper checks still apply). Use for e.g. a repo where
# automated comments are an intended workflow: "yourorg/your-bot-board".
PUBLIC_EXEMPT = []

PROTECTED_FILE = re.compile(
    r"(\.env($|\.)"                                  # .env / .env.local / .env.production
    r"|(^|/)\.git/"                                  # git internals (NOT .gitignore)
    r"|(^|/)secrets?\.(ya?ml|json|toml)"
    r"|(^|/)credentials\.json"
    r"|\.pem$|\.key$|(^|/)id_rsa"
    r"|/\.claude/settings(\.local)?\.json$"          # SELF: settings
    r"|/\.claude/hooks/"                             # SELF: guard scripts
    r"|(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock"
    r"|Pipfile\.lock|uv\.lock|flake\.lock|composer\.lock|Gemfile\.lock)$)",
    re.IGNORECASE,
)

# command-position anchor: start | after a shell separator | optional sudo/xargs/time
_CMD = r"(?:^|[\n;&|(]|&&|\|\|)\s*(?:sudo\s+|xargs\s+|time\s+)?"
# argument span: never crosses a command separator
_ARG = r"[^|\n;&]*"

DESTRUCTIVE_BASH = re.compile(
    _CMD + r"rm\s+-[A-Za-z]*r[A-Za-z]*f"             # rm -rf / -fr / -rfv (executed)
    r"|" + _CMD + r"rm\s+-[A-Za-z]*f[A-Za-z]*r"
    r"|" + _CMD + r"dd\s+if="
    r"|" + _CMD + r"mkfs\b"
    r"|" + _CMD + r"chmod\s+-R\s+777"
    r"|>\s*/dev/sd",                                 # redirect to a block device
    re.IGNORECASE,
)

# guard self-tamper: mutating verb (executed) or redirect targeting the guard paths
SELF_TAMPER = re.compile(
    _CMD + r"(?:rm|mv|cp|tee|truncate)\b" + _ARG + r"/\.claude/(?:hooks|settings)"
    r"|" + _CMD + r"sed\s+-i\S*\s" + _ARG + r"/\.claude/(?:hooks|settings)"
    r"|>\s*" + _ARG + r"/\.claude/(?:hooks|settings)",
    re.IGNORECASE,
)

# git global flags that may sit between `git` and the verb (anchor evasion:
# `git -C dir push`, `git --no-pager push` would otherwise slip past)
_GITOPT = r"(?:(?:-C|-c)\s+\S+\s+|--\S+\s+)*"

# externally-visible: pushes, GitHub writes, package publishing
PUBLIC_BASH = re.compile(
    _CMD + r"git\s+" + _GITOPT + r"push\b"
    r"|" + _CMD + r"gh\s+(?:issue|pr)\s+(?:comment|close|create|edit|reopen|merge|review|ready|lock)\b"
    r"|" + _CMD + r"gh\s+release\s+(?:create|upload|edit|delete)\b"
    r"|" + _CMD + r"gh\s+repo\s+(?:create|delete|edit|rename|archive|fork)\b"
    r"|" + _CMD + r"gh\s+gist\s+(?:create|edit|delete)\b"
    r"|" + _CMD + r"(?:npm|pnpm|yarn)\s+publish\b"
    r"|" + _CMD + r"(?:cargo|uv|poetry|flit)\s+publish\b"
    r"|" + _CMD + r"twine\s+upload\b"
    r"|" + _CMD + r"gem\s+push\b",
    re.IGNORECASE,
)
GH_API = re.compile(_CMD + r"gh\s+api\b", re.IGNORECASE)
GH_API_MUTATING = re.compile(
    r"(?:-X|--method)\s+(?:POST|PATCH|PUT|DELETE)\b"
    r"|(?:^|\s)(?:-f|-F|--field|--raw-field|--input)\b",
    re.IGNORECASE,
)

# Command substitution and eval EXECUTE their payload, evading the
# command-position anchor. $(...)/`...` contents are scanned as their own
# commands (single-quoted spans don't substitute, so those drop first); when
# eval / sh -c sits at a command position, every quoted span is scanned as its
# own command too.
_SQUOTE = re.compile(r"'[^']*'")
SUBST = re.compile(r"\$\(([^)]*)\)|`([^`]*)`")
_QSPAN = re.compile(r"'([^']*)'|\"([^\"]*)\"")
EVAL_POS = re.compile(_CMD + r"(?:eval\b|(?:ba|z|fi)?sh\s+-\w*c\b)", re.IGNORECASE)


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))
    sys.exit(0)


def main():
    try:
        data = json.load(sys.stdin)
        tool = data.get("tool_name", "")
        sid = data.get("session_id") or ""
        ti = data.get("tool_input") or {}

        hit = None
        if tool in ("Edit", "Write", "MultiEdit"):
            fp = ti.get("file_path", "")
            if fp and PROTECTED_FILE.search(fp):
                hit = f"protected file: {fp}"
        elif tool == "Bash":
            cmd = ti.get("command", "")
            snippet = cmd if len(cmd) <= 120 else cmd[:117] + "..."
            texts = [cmd] if cmd else []
            if cmd:
                live = _SQUOTE.sub("", cmd)  # single quotes don't substitute
                texts += [m.group(1) or m.group(2) or ""
                          for m in SUBST.finditer(live)]
                if EVAL_POS.search(cmd):  # eval/sh -c run their quoted payload
                    texts += [m.group(1) or m.group(2) or ""
                              for m in _QSPAN.finditer(cmd)]
            if any(DESTRUCTIVE_BASH.search(t) or SELF_TAMPER.search(t)
                   for t in texts):
                hit = f"destructive/guard-tamper command: {snippet}"
            elif not any(s in cmd for s in PUBLIC_EXEMPT) and any(
                    PUBLIC_BASH.search(t)
                    or (GH_API.search(t) and GH_API_MUTATING.search(t))
                    for t in texts):
                hit = f"public/externally-visible action: {snippet}"

        if not hit:
            sys.exit(0)  # allow

        # one-shot !force override
        force_path = os.path.join(STATE_DIR, f"force-{sid}") if sid else None
        if force_path and os.path.exists(force_path):
            try:
                os.remove(force_path)
            except FileNotFoundError:
                pass
            print(json.dumps({"systemMessage": f"⚠️ !force consumed — allowing once: {hit}"}))
            sys.exit(0)

        deny(
            f"🛑 Blocked ({hit}).\n"
            "Off-limits even with !go [protect-gate]. If the user truly wants it: "
            "they type !force (one-time), then retry. Or they run it themselves "
            "in the terminal."
        )
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"systemMessage": f"⚠️ protect-gate errored ({e}); allowing. Fix the hook."}))
        sys.exit(0)


if __name__ == "__main__":
    main()
