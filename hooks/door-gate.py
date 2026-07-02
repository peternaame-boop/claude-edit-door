#!/usr/bin/env python3
"""PreToolUse hook — blocks file edits while the edit "door" is closed.

Door open = the file ~/.claude/hooks/door-state/<session_id> exists (created
when the user types !go, removed when they type !stop — see door-recorder.py).

Gated: the Edit/Write/MultiEdit tools AND write-shaped Bash — redirects
(> >>), tee, sed -i, cp/mv/rsync/install/truncate/dd of=, and
python/perl/ruby/node -c/-e one-liners containing file-write calls. A Bash
command passes only if every write target resolves under /tmp (throwaway
scratch); unresolvable targets ($VAR, backticks) count as real files. /tmp is
exempt for Edit/Write too. This is a seatbelt, not a vault: it catches the
common write verbs (a careless model), not every conceivable file effect.

Why it works even in bypass-permissions mode: PreToolUse hooks still fire and
can deny tool calls when permission prompts are disabled. So you keep a hard
edit gate without living with constant prompts.

Note: "don't edit a file you haven't read" is enforced natively by Claude Code,
so this hook doesn't re-check it. It does exactly one thing: no file changes
without the user's explicit !go.

Fails OPEN-but-LOUD on internal error — a buggy guard must never lock the user
out of their own workflow; it warns instead.
"""
import os
import sys
import json
import re
import shlex

STATE_DIR = os.path.expanduser("~/.claude/hooks/door-state")
GATED = {"Edit", "Write", "MultiEdit"}


def is_scratch(fp):
    """True if fp resolves to somewhere under /tmp (throwaway scratch space).
    realpath collapses ../ and symlinks so /tmp/../home/... can't masquerade."""
    if not fp:
        return False
    real = os.path.realpath(fp)
    tmp = os.path.realpath("/tmp")
    return real == tmp or real.startswith(tmp + os.sep)


# ---- Bash write-verb detection ----------------------------------------------
# A quoted string is one shlex token, so `git commit -m "a > b"` cannot
# false-trigger. Unresolvable targets ($VAR, backticks) count as real files.

WRAPPERS = {"sudo", "xargs", "time", "env", "nice", "nohup", "command"}
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_SEP = re.compile(r"[;|\n]+|(?<!>)&+|\(")  # & splits, except fd-dup >&
_REDIR_TOK = re.compile(r"^\d*&?>{1,2}(.*)$")
_SINK = re.compile(r"^(&\d+|/dev/(null|stdout|stderr|tty))$")
_ENVASSIGN = re.compile(r"^\w+=")
_INTERP = re.compile(r"^(python[\d.]*|perl|ruby|node)$")
_WRITE_MARK = re.compile(
    r"open\s*\([^)]*['\"][wax>]"          # open(...,'w'/'a'/'x') + perl open(F,'>f')
    r"|\.write(?:lines)?\s*\("
    r"|write_text\s*\(|write_bytes\s*\("
    r"|writeFile|appendFile"
    r"|os\.(?:remove|unlink|rename|replace)\s*\("
    r"|shutil\.(?:copy|move|rmtree)"
    r"|\.unlink\s*\("
)
_QPATH = re.compile(r"['\"]([/~][^'\"]*)['\"]")


def _scratch_target(tok, cwd):
    """True only if tok clearly resolves under /tmp or into a harmless sink."""
    if not tok:
        return False
    if _SINK.match(tok):
        return True
    if "$" in tok or "`" in tok:
        return False  # unresolvable — assume it's a real file
    t = os.path.expanduser(tok)
    if not os.path.isabs(t):
        t = os.path.join(cwd or os.getcwd(), t)
    return is_scratch(t)


def _segments(cmd):
    """Split on unquoted ; & | newline ( — quoted spans masked, indices kept."""
    masked = _QUOTED.sub(lambda m: "\x00" * len(m.group()), cmd)
    segs, start = [], 0
    for m in _SEP.finditer(masked):
        segs.append(cmd[start:m.start()])
        start = m.end()
    segs.append(cmd[start:])
    return [s.strip() for s in segs if s.strip()]


def bash_write_hit(cmd, cwd):
    """Description of the first file-write aimed outside /tmp, else None."""
    if not cmd:
        return None
    for seg in _segments(cmd):
        try:
            toks = shlex.split(seg)
        except ValueError:
            toks = seg.split()
        while toks and (os.path.basename(toks[0]) in WRAPPERS
                        or _ENVASSIGN.match(toks[0])):
            toks = toks[1:]
        if not toks:
            continue
        verb = os.path.basename(toks[0])
        args = toks[1:]
        plain = [t for t in args if not t.startswith("-")]

        for i, t in enumerate(toks):  # redirects: > >> N> &>
            m = _REDIR_TOK.match(t)
            if not m:
                continue
            tgt = m.group(1) or (toks[i + 1] if i + 1 < len(toks) else "")
            if not _scratch_target(tgt, cwd):
                return f"redirect into {tgt or 'an unresolved path'}"

        tgts = []
        if verb == "tee":
            tgts = plain
        elif verb in ("cp", "mv", "install", "rsync") and len(plain) >= 2:
            tgts = [plain[-1]]
        elif verb == "truncate" and plain:
            tgts = [plain[-1]]
        elif verb == "dd":
            tgts = [t[3:] for t in args if t.startswith("of=")]
        elif verb == "sed" and any(t == "--in-place" or t.startswith("-i")
                                   for t in args):
            tgts = plain[1:]  # first non-flag arg is the sed script
        for t in tgts:
            if not _scratch_target(t, cwd):
                return f"{verb} writing {t}"

        if _INTERP.match(verb) and any(t in ("-c", "-e") for t in args):
            if _WRITE_MARK.search(seg):
                paths = _QPATH.findall(seg)
                if not paths or not all(_scratch_target(p, cwd) for p in paths):
                    return f"{verb} one-liner with file-write calls"
    return None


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
        ti = data.get("tool_input") or {}

        what = ""  # set in every branch that falls through; allow() never returns
        if tool in GATED:
            fp = ti.get("file_path", "")
            if is_scratch(fp):
                allow()  # scratch space — the door guards real files, not /tmp
            what = f"editing: {fp or 'this file'}"
        elif tool == "Bash":
            hit = bash_write_hit(ti.get("command", ""), data.get("cwd") or "")
            if not hit:
                allow()  # not write-shaped (or /tmp-only) — Bash is otherwise ungated here
            what = f"Bash file-write — {hit}"
        else:
            allow()

        sid = data.get("session_id") or ""
        if not sid:
            print(json.dumps({"systemMessage": "⚠️ door-gate: no session_id, allowing edit."}))
            allow()

        if os.path.exists(os.path.join(STATE_DIR, sid)):
            allow()  # door open

        deny(
            "🔒 Edits are LOCKED — the user hasn't given the go for this work.\n"
            f"Blocked: {what}\n"
            "Ask the user to type !go to unlock edits, then proceed. [door-gate]"
        )
    except SystemExit:
        raise
    except Exception as e:  # fail open but loud
        print(json.dumps({"systemMessage": f"⚠️ door-gate errored ({e}); allowing edit. Fix the hook."}))
        sys.exit(0)


if __name__ == "__main__":
    main()
