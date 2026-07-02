#!/usr/bin/env bash
# Self-contained verification for the edit-door hooks — fires each guard with
# synthetic stdin and checks the verdict. Run from anywhere:
#   bash test.sh
# Tests the copies in this repo's hooks/ dir (NOT your installed ones), uses a
# throwaway session id, and cleans up its state files on exit.
set -u
H="$(cd "$(dirname "$0")/hooks" && pwd)"
SID="DOOR-TEST-$$"
ST="$HOME/.claude/hooks/door-state"
trap 'rm -f "$ST/$SID" "$ST/force-$SID"' EXIT

pass=0; fail=0
# verdict <script> <json> -> prints "deny" or "allow"
verdict(){ echo "$2" | python3 "$H/$1" | grep -q '"permissionDecision": "deny"' && echo deny || echo allow; }
chk(){ if [ "$2" = "$3" ]; then echo "  ok   $1"; pass=$((pass+1)); else echo "  FAIL $1  (got:$2 want:$3)"; fail=$((fail+1)); fi; }

echo "== door: no edit without !go =="
chk "edit while LOCKED -> deny"   "$(verdict door-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"/p/a.py\"}}")" deny
echo "{\"session_id\":\"$SID\",\"prompt\":\"go ahead !go\"}" | python3 "$H/door-recorder.py" >/dev/null
chk "edit after !go -> allow"     "$(verdict door-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"/p/a.py\"}}")" allow
chk "Read never gated -> allow"   "$(verdict door-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"/p/a.py\"}}")" allow
echo "{\"session_id\":\"$SID\",\"prompt\":\"done !stop\"}" | python3 "$H/door-recorder.py" >/dev/null
chk "edit after !stop -> deny"    "$(verdict door-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"/p/a.py\"}}")" deny
echo "{\"session_id\":\"$SID\",\"prompt\":\"!go but also !stop\"}" | python3 "$H/door-recorder.py" >/dev/null
chk "both tokens -> stop wins"    "$(verdict door-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"/p/a.py\"}}")" deny

echo "== protect-gate: protected files (even with door open) =="
echo "{\"session_id\":\"$SID\",\"prompt\":\"!go\"}" | python3 "$H/door-recorder.py" >/dev/null
for f in "/p/.env" "/p/secrets.yaml" "/p/id_rsa" "/p/flake.lock"; do
  chk "edit $f -> deny" "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$f\"}}")" deny
done
chk "edit /p/normal.py -> allow"  "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"/p/normal.py\"}}")" allow
chk "edit /p/.gitignore -> allow" "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"/p/.gitignore\"}}")" allow

echo "== protect-gate: destructive bash =="
chk "rm -rf /tmp/x -> deny"       "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm -rf /tmp/x\"}}")" deny
chk "cd /x && rm -rf y -> deny"   "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"cd /x && rm -rf y\"}}")" deny
chk "dd if=.. -> deny"            "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"dd if=/dev/zero of=/x\"}}")" deny

echo "== protect-gate: mentioned-not-executed -> allow =="
chk "grep 'rm -rf' -> allow"      "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"grep 'rm -rf' notes.txt\"}}")" allow
chk "commit msg mention -> allow" "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git commit -m 'drop rm -rf usage'\"}}")" allow
chk "separator span FP -> allow"  "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm /tmp/x; ls $HOME/.claude/hooks/\"}}")" allow

echo "== protect-gate: guard self-tamper =="
chk "rm a hook -> deny"           "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm $HOME/.claude/hooks/door-gate.py\"}}")" deny
chk "redirect > settings -> deny" "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"echo x > $HOME/.claude/settings.json\"}}")" deny
chk "cat settings (read) -> allow" "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"cat $HOME/.claude/settings.json\"}}")" allow

echo "== protect-gate: public/externally-visible actions =="
chk "git push -> deny"            "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git push origin main\"}}")" deny
chk "git commit -> allow"         "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git commit -m wip\"}}")" allow
chk "gh issue comment -> deny"    "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"gh issue comment 5 -R foo/bar --body hi\"}}")" deny
chk "gh issue view -> allow"      "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"gh issue view 5 -R foo/bar\"}}")" allow
chk "gh pr merge -> deny"         "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"gh pr merge 12 --squash\"}}")" deny
chk "gh api GET -> allow"         "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"gh api repos/foo/bar\"}}")" allow
chk "gh api -X POST -> deny"      "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"gh api repos/foo/bar -X POST\"}}")" deny
chk "npm publish -> deny"         "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"npm publish\"}}")" deny

echo "== !force one-shot override =="
echo "{\"session_id\":\"$SID\",\"prompt\":\"override !force\"}" | python3 "$H/door-recorder.py" >/dev/null
chk "git push WITH !force -> allow once" "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git push origin main\"}}")" allow
chk "git push after consumed -> deny"    "$(verdict protect-gate.py "{\"session_id\":\"$SID\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git push origin main\"}}")" deny

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ] && echo "ALL GREEN ✅" || echo "RED ❌"
exit "$fail"
