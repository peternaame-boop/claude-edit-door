# claude-edit-door

Hard guardrails for Claude Code, enforced by the harness — not by trusting the
model to remember instructions.

**The mechanic in one line: Claude cannot edit files until you type `!go` —
via the edit tools OR write-shaped Bash (`>`, `tee`, `sed -i`, `cp`,
`python -c` one-liners; `/tmp` stays free) — cannot touch dangerous things
even after `!go`, and one `!force` from you overrides exactly one blocked
action.**

## Why hooks instead of CLAUDE.md

Rules in CLAUDE.md ("don't edit without approval") are instructions the model
can ignore under pressure — and eventually will. A `PreToolUse` hook is not:
it runs *outside* the model and denies the tool call before it executes.
Crucially, **PreToolUse denials still fire in bypass-permissions mode**, so
you can run promptless and still keep hard gates.

## The three tokens

| You type | Effect |
|---|---|
| `!go` | Door OPEN — Edit/Write allowed (this session) |
| `!stop` | Door CLOSED — edits blocked again |
| `!force` | One-shot override — the NEXT protect-gate block is allowed once |

Tokens are matched literally against **your typed prompt** (UserPromptSubmit
hook). The model can never open the door or arm a force itself.

## The three hooks

```
hooks/door-recorder.py   UserPromptSubmit  reads !go/!stop/!force, writes state files
hooks/door-gate.py       PreToolUse        denies Edit/Write AND write-shaped Bash while door closed (/tmp exempt)
hooks/protect-gate.py    PreToolUse        denies high-blast-radius actions even with door open
```

State lives in `~/.claude/hooks/door-state/<session_id>` — one file per
session, present = open. New sessions always start locked.

### What protect-gate blocks (door open or not)

- **Protected files:** `.env*`, `.git/` internals, secrets/credentials, keys,
  lockfiles (`flake.lock`, `package-lock.json`, …)
- **Destructive Bash:** `rm -rf`, `dd if=`, `mkfs`, `chmod -R 777`, block-device redirects
- **Self-tamper:** any attempt to edit/remove/redirect into `~/.claude/hooks/`
  or `settings.json` — the guards can't disable themselves
- **Public actions:** `git push`, `gh issue/pr comment|close|create|merge|…`,
  `gh release/repo/gist` writes, `gh api` mutations, `npm/uv/cargo/twine/gem`
  publishing — nothing goes out under your name without `!force`

Patterns are anchored to command position, so *mentioning* a dangerous string
(`grep "rm -rf"`, a commit message) does not false-trigger — only executing it
does. Executed laundering is caught: `` `git push` ``/`$(git push)` contents
and `eval "git push"`/`bash -c "..."` payloads are scanned as their own
commands, and git global flags (`git -C dir push`, `git --no-pager push`)
don't slip the anchor. All gates fail **open but loud**: a crashing hook warns
instead of locking you out.

## Install

1. Copy the three files from `hooks/` to `~/.claude/hooks/`
   (or run `bash install.sh`, which also merges settings and backs them up).
2. Merge into `~/.claude/settings.json`:

```json
"hooks": {
  "PreToolUse": [
    { "matcher": "Edit|Write|MultiEdit|Bash",
      "hooks": [{ "type": "command", "command": "python3 ~/.claude/hooks/door-gate.py", "timeout": 10 }] },
    { "matcher": "Edit|Write|MultiEdit|Bash",
      "hooks": [{ "type": "command", "command": "python3 ~/.claude/hooks/protect-gate.py", "timeout": 10 }] }
  ],
  "UserPromptSubmit": [
    { "hooks": [{ "type": "command", "command": "python3 ~/.claude/hooks/door-recorder.py", "timeout": 10 }] }
  ]
}
```

3. Start a **new** Claude Code session (hooks load at session start).
4. Verify: `bash test.sh` (runs every gate with synthetic input — all green
   or it exits nonzero). Or live: ask Claude to edit a file; it should tell
   you edits are locked and ask for `!go`.

## Configuration

- `PUBLIC_EXEMPT` in `protect-gate.py`: substrings that exempt a command from
  the *public* gate only — e.g. a bot/coordination repo where automated
  comments are the intended workflow. Destructive/tamper checks still apply.
- All regexes are plain Python in one file each — extend `PUBLIC_BASH` /
  `PROTECTED_FILE` to taste, and add a matching line to `test.sh`.

## Honest limitations

- door-gate's Bash write detection is a seatbelt, not a vault: it catches the
  common write verbs (`>`/`>>`, `tee`, `sed -i`, `cp/mv/rsync/install`,
  `truncate`, `dd of=`, `python/perl/ruby/node -c/-e` write one-liners) aimed
  outside `/tmp`, and conservatively denies unresolvable targets (`$VAR`).
  Known misses: `sort -o`, `curl -o`, `find -exec sed -i`, `touch`/`mkdir`.
  A determined adversary beats it; a careless model doesn't.
- protect-gate is a regex, not a shell parser. It's tested against the obvious
  evasions (see `test.sh`), but a determined adversary beats a regex; the
  threat model here is a well-meaning-but-overeager model, not malware.
- Known false positive: `gh api graphql -f query=...` (a read) trips the
  mutation heuristic → needs `!force`. Known overreach: `git push --dry-run`
  is gated like a real push.
- Per-session state: a resumed/compacted session gets a new session_id and
  starts locked — you'll occasionally re-type `!go`. That's the safe
  direction to fail in.

## Uninstall

Remove the three hook entries from `settings.json`, delete the three files
and `~/.claude/hooks/door-state/`.
