#!/usr/bin/env bash
# hunt-loop.sh — GENERIC per-target hunting loop (Q6: decouple from microkeeper).
#
# Runs a full recon->validate cycle on ANY target, one at a time, with cleanly
# isolated per-target state, scope and artefacts:
#   /root/state/recon/<slug>/{surface,loop,delta,evidence}
#
# ROLE MAP (operator spec, Q8):
#   research  = commandcode        (external writeup intake -> skill upgrade)
#   recon     = hermes             (delta + enumeration)
#   hunt      = hermes             (attack the priority surfaces)
#   bypass+chain = opencode        (control bypass + escalation chaining)
#   validate  = opencode           (reproduce + negative controls -> verdict JSON)
#   report    = deterministic report-pdf.sh -> Discord PDF (never an LLM)
# Every ladder is probe-based and ENDS at hermes, so a lapsed CLI credential
# degrades a stage instead of skipping it.
#
# usage: hunt-loop.sh --target <host> [--slug S] [--scope FILE]
#                     [--phases coverage,surface,recon,hunt,chain,validate]
#                     [--dry-run] [--resume]
set -uo pipefail
export PATH="/root/.hermes/hermes-agent/.hermes/bin:/root/go/bin:/usr/local/bin:/root/.local/bin:/usr/bin:/bin:${PATH:-}"

# gct <grep-args...> — like `grep -c` but ALWAYS yields exactly one integer.
# `$(grep -c X f || echo 0)` is a trap: grep -c prints "0" AND exits 1 on no match,
# so the fallback appends a second 0 -> "0\n0" -> "[ 0\n0 -gt 0 ]: integer expression expected".
gct(){ local n; n=$(grep -c "$@" 2>/dev/null); printf '%s' "${n:-0}"; }


TARGET=""; SLUG=""; SCOPE=""; PHASES="coverage,surface,probes,recon,auth,hunt,chain,l6,validate,report,l10"; DRY=0; RESUME=0

# ---- P0 SAFETY: operator stop switch (fail closed, never auto-resume) ----
STOP_FILE="${HUNT_STOP_FILE:-/root/state/STOP}"
export HUNT_STOP_FILE="$STOP_FILE"
# R31: orchestrator.py (checkpoint-get/set) and child helpers inherit the DB path.
export HUNT_DB="${HUNT_DB:-/root/state/hunt.db}"
stop_check(){ if [ -f "$STOP_FILE" ]; then log "STOP file present ($STOP_FILE) — refusing to continue, no auto-resume"; exit 130; fi; }
on_signal(){ log "STOP: signal received — halting; children terminated; no auto-resume"; touch "$STOP_FILE" 2>/dev/null; pkill -TERM -P $$ 2>/dev/null; exit 130; }
trap on_signal INT TERM

HOSTS_FILE=""; EXCL_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift 2;;
    --slug) SLUG="$2"; shift 2;;
    --scope) SCOPE="$2"; shift 2;;
    --hosts) HOSTS_FILE="$2"; shift 2;;
    --exclusions) EXCL_FILE="$2"; shift 2;;
    --phases) PHASES="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    --resume) RESUME=1; shift;;
    *) echo "unknown arg: $1"; exit 2;;
  esac
done
[ -n "$TARGET" ] || { echo "usage: hunt-loop.sh --target <host> [...]"; exit 2; }
[ -n "$SLUG" ] || SLUG="$(printf '%s' "$TARGET" | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9]/-/g')"
HA=/root/hackbot-architecture
STATE=/root/state/recon/$SLUG; SURF=$STATE/surface; DEL=$STATE/delta; LOGD=$STATE/logs
LOOPD=$STATE/loop
if [ -f "$STOP_FILE" ]; then
  _stopmsg="STOP file present ($STOP_FILE) — refusing to continue, no auto-resume"
  printf '%s\n' "$_stopmsg" >&2
  if [ -d "$STATE/logs" ]; then
    printf '[%s] %s\n' "$(date '+%F %T')" "$_stopmsg" >> "$STATE/logs/pass-$(date +%Y%m%d-%H%M)-$SLUG.log"
  fi
  exit 130
fi
export L10_MONITOR_DIR="${L10_MONITOR_DIR:-$LOOPD/l10-monitor}"
# ---- P0: scope/policy config must exist before ANY stage runs (fail closed) ----
export HUNT_SCOPE_CONFIG="${HUNT_SCOPE_CONFIG:-$STATE/scope.json}"
export HUNT_POLICY_CONFIG="${HUNT_POLICY_CONFIG:-$STATE/policy.json}"
[ -f "$HUNT_SCOPE_CONFIG" ] || { printf "FATAL: no scope config at %s — fail closed\n" "$HUNT_SCOPE_CONFIG" >&2; exit 78; }
[ -f "$HUNT_POLICY_CONFIG" ] || { printf "FATAL: no policy config at %s — fail closed\n" "$HUNT_POLICY_CONFIG" >&2; exit 78; }
mkdir -p "$STATE" "$SURF" "$DEL" "$LOGD" "$LOOPD" "$LOOPD/validations"
LOG="$LOGD/pass-$(date +%Y%m%d-%H%M)-$SLUG.log"
LEADS="$LOOPD/leads.jsonl"; CHAINS="$LOOPD/chains.jsonl"; HELD="$LOOPD/held.jsonl"
COV="$LOOPD/coverage.tsv"
touch "$LEADS" "$CHAINS" "$HELD"
[ -n "$SCOPE" ] && [ -f "$SCOPE" ] && cp -f "$SCOPE" "$STATE/scope.txt"
SCOPE_TXT="$STATE/scope.txt"
HOSTS_TXT="$STATE/allowlist.txt"
[ -n "$HOSTS_FILE" ] && [ -f "$HOSTS_FILE" ] && cp -f "$HOSTS_FILE" "$HOSTS_TXT"
EXCL_TXT="$STATE/exclusions.txt"
[ -n "$EXCL_FILE" ] && [ -f "$EXCL_FILE" ] && cp -f "$EXCL_FILE" "$EXCL_TXT"
SKILL_CORE="$HA/knowledge/SKILL-CORE.md"
SKILL_INDEX="$HA/knowledge/SKILL-INDEX.md"
# The curated Hermes skill. Until 2026-12-05 NOTHING in this harness referenced it, so the loop
# reasoned from the 4KB SKILL-CORE.md only and never saw the per-class playbooks.
VSKILL="/root/.hermes/skills/web/web-vulnerability-hunting"
[ -d "$VSKILL" ] || VSKILL="$HA/skills/web-vulnerability-hunting"
SUBCLASS="$LOOPD/subclass-checklist.md"
[ -f "$SUBCLASS" ] || cp -f /root/state/recon/microkeeper/loop/subclass-checklist.md "$SUBCLASS" 2>/dev/null || true
UA_B="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

exec 9>"$LOOPD/.pass.lock"
flock -n 9 || { echo "a $SLUG pass is already running — exit 75"; exit 75; }

log(){ echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }
notch(){ bash "$HA/notch.sh" "$1" >/dev/null 2>&1 || echo "notch failed"; }

# ---- R31 persistent checkpoints / opt-in resume (existing checkpoints table, unchanged schema) ----
# LIFECYCLE:
#   Key format: loop.<slug>.phase.<phase>  (per slug+phase, NO pass id).
#   Storage: existing checkpoints(key,value,updated) table via orchestrator.py
#            checkpoint-set / checkpoint-get. No new table, column or clear command.
#   WRITE RULE: checkpoint-set <key> COMPLETE ONLY when the phase exits rc 0, this is
#            NOT a dry run, AND loop/stage-status.json contains an entry for the mapped
#            stage (explicit phase->stage map below) with status OK or COMPLETED.
#            Phases whose stage status is SKIPPED/FAILED/BLOCKED/missing/malformed
#            NEVER write COMPLETE.
#   READ RULE: opt-in --resume only (default without --resume runs every phase as
#            before). Reads orchestrator.py checkpoint-get and skips the phase ONLY
#            when the strictly parsed value is exactly COMPLETE. MISSING/empty/
#            malformed/unknown/non-COMPLETE/command error fails closed (phase executes).
#            RESET (or any other value) is NOT COMPLETE and therefore executes.
#   MANUAL RESET: once a full pass writes all phases COMPLETE, later --resume runs skip
#            them until an operator explicitly resets/clears the keys using the
#            existing orchestrator/sqlite mechanism, e.g.
#              HUNT_DB=<db> python3 "$HA/orchestrator.py" checkpoint-set \
#                loop.<slug>.phase.<phase> RESET
#            or
#              sqlite3 <db> "DELETE FROM checkpoints WHERE key LIKE 'loop.<slug>.phase.%'"
#            There is NO automatic reset and NO new clear/reset command in Batch 1.
phase_stage_name(){
  case "$1" in
    coverage) printf '%s' coverage;;
    surface) printf '%s' surface;;
    probes) printf '%s' probes;;
    recon) printf '%s' recon;;
    auth) printf '%s' auth;;
    hunt) printf '%s' hunt;;
    chain) printf '%s' chain;;
    l6) printf '%s' l6;;
    validate) printf '%s' validate;;
    report) printf '%s' report;;
    l10) printf '%s' l10;;
    *) return 1;;
  esac
}
ckpt_key(){ printf 'loop.%s.phase.%s' "$SLUG" "$1"; }
# returns 0 ONLY when orchestrator checkpoint-get exits 0 AND value strictly parses to COMPLETE
resume_phase_complete(){
  local key out
  key="$(ckpt_key "$1")"
  [ -f "$HUNT_DB" ] || return 1
  out=$(HUNT_DB="$HUNT_DB" python3 "$HA/orchestrator.py" checkpoint-get "$key" 2>/dev/null) || return 1
  python3 - "$key" "$out" <<'PY'
import sys
key, out = sys.argv[1], sys.argv[2]
# strict single-line parse: "<key> = <value> (updated <ts>)"
if "\n" in out or "\r" in out:
    sys.exit(1)
prefix = key + " = "
marker = " (updated "
if not out.startswith(prefix):
    sys.exit(1)
rest = out[len(prefix):]
if not rest.endswith(")"):
    sys.exit(1)
idx = rest.rfind(marker)
if idx <= 0:
    sys.exit(1)
value = rest[:idx]
updated = rest[idx + len(marker):-1]
if marker in value or not updated:
    sys.exit(1)
sys.exit(0 if value == "COMPLETE" else 1)
PY
}
stage_status_ok(){
  local stage
  stage="$(phase_stage_name "$1")" || return 1
  python3 - "$LOOPD/stage-status.json" "$stage" <<'PY'
import json, sys
p, stage = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(p, encoding="utf-8"))
except Exception:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
stages = d.get("stages")
if not isinstance(stages, dict):
    sys.exit(1)
entry = stages.get(stage)
if not isinstance(entry, dict):
    sys.exit(1)
sys.exit(0 if entry.get("status") in ("OK", "COMPLETED") else 1)
PY
}
checkpoint_maybe_set(){
  local ph="$1" rc="${2:-1}" key stage
  [ "$rc" -eq 0 ] || return 0
  [ "$DRY" = 1 ] && { log "   checkpoint: dry-run — not writing for $ph"; return 0; }
  stop_check
  stage="$(phase_stage_name "$ph")" || { log "   checkpoint: unknown phase '$ph' — not writing"; return 0; }
  if ! stage_status_ok "$ph"; then
    log "   checkpoint: NOT written for $ph (stage-status '$stage' missing/malformed/not OK/COMPLETED)"
    return 0
  fi
  key="$(ckpt_key "$ph")"
  if HUNT_DB="$HUNT_DB" python3 "$HA/orchestrator.py" checkpoint-set "$key" COMPLETE >>"$LOG" 2>&1; then
    log "   checkpoint: $key = COMPLETE"
  else
    log "   ERROR: checkpoint-set failed for $key"
  fi
  return 0
}

# ---- R40 resource-blocked marker contract (per-loopd workspace, fail-closed) ----
R40_RESOURCE_FALLBACK=""
R40_SKIP_RC=75

r40_marker_path(){ printf '%s/.resource_blocked' "$LOOPD"; }

r40_marker_create(){
  local mp="${1:-$(r40_marker_path)}" rgout="${2:-}" rgrc="${3:-1}"
  if R40_GATE_OUT="$rgout" R40_GATE_RC="$rgrc" python3 - "$mp" "$SLUG" "$LOOPD" "$$" "${PROBE_MAX_AGENTS:-4}" 2>/dev/null <<'PY'
import datetime, json, os, re, sys, tempfile, time
mp, slug, loopd, pid, max_agents = sys.argv[1:6]
out = os.environ.get("R40_GATE_OUT", "")
rc = str(os.environ.get("R40_GATE_RC", "1"))
m = re.search(r"OVER:\s*([^\n]+)", out)
over = [x.strip() for x in m.group(1).split(",") if x.strip()] if m else []
if not over:
    over = ["resource_threshold_exceeded:rc=" + rc]
if not os.path.isdir(loopd) or os.path.islink(mp):
    sys.exit(2)
tmp = None
try:
    fd, tmp = tempfile.mkstemp(prefix=".resource_blocked.tmp.", dir=loopd)
    os.close(fd)
    os.chmod(tmp, 0o600)
    data = {"version": 1, "kind": "resource_gate", "slug": slug,
            "loopd": os.path.realpath(loopd), "pid": int(pid),
            "created_epoch": int(time.time()),
            "created_iso": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "max_agents": int(max_agents), "over": over, "source": "ops.py resources"}
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, sort_keys=True)
        f.write("\n")
    os.replace(tmp, mp)
    sys.exit(0)
except Exception:
    try:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
    except Exception:
        pass
    sys.exit(4)
PY
  then
    if [ -e "$mp" ] && [ ! -L "$mp" ]; then
      log "   R40 RESOURCE BLOCK: marker written $mp (slug=$SLUG loopd=$LOOPD rc=$rgrc)"
      R40_RESOURCE_FALLBACK=""
      return 0
    fi
  fi
  log "   R40 RESOURCE GATE ERROR: marker creation failed ($mp) — fail-closed"
  R40_RESOURCE_FALLBACK="marker_create_failed"
  return 1
}

r40_marker_remove(){
  local mp; mp="$(r40_marker_path)"
  if [ ! -e "$mp" ] && [ ! -L "$mp" ]; then
    R40_RESOURCE_FALLBACK=""
    return 0
  fi
  rm -f -- "$mp" >/dev/null 2>&1 || true
  if [ -e "$mp" ] || [ -L "$mp" ]; then
    log "   R40 RESOURCE GATE ERROR: marker removal failed ($mp) — preserving marker, fail-closed"
    R40_RESOURCE_FALLBACK="marker_remove_failed"
    return 1
  fi
  log "   R40 RESOURCE CLEAR: marker removed $mp"
  R40_RESOURCE_FALLBACK=""
  return 0
}

r40_gate_check(){
  R40_BLOCK_REASON=""
  if [ -n "${R40_RESOURCE_FALLBACK:-}" ]; then
    R40_BLOCK_REASON="fail-closed fallback: ${R40_RESOURCE_FALLBACK}"
    return 1
  fi
  local mp ttl st status reason
  mp="$(r40_marker_path)"
  if [ ! -e "$mp" ] && [ ! -L "$mp" ]; then
    return 0
  fi
  ttl="${R40_MARKER_TTL:-900}"
  st=$(python3 - "$mp" "$SLUG" "$LOOPD" "$ttl" 2>/dev/null <<'PY'
import json, os, sys, time
mp, slug, loopd, ttl = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
try:
    ttl = int(ttl)
except Exception:
    ttl = 900

def emit(status, reason):
    print(status + "|" + str(reason).replace("\n", " ")[:300])
    sys.exit(0)

def invalid(reason):
    try:
        age = time.time() - os.path.getmtime(mp)
    except Exception:
        age = 0
    emit("INVALID_STALE" if age > ttl else "INVALID_BLOCK", reason + " age=%.0fs" % age)

try:
    if os.path.islink(mp):
        emit("INVALID_BLOCK", "symlink marker not allowed")
    if not os.path.isfile(mp):
        emit("INVALID_BLOCK", "marker is not a regular file")
    if os.path.getsize(mp) > 65536:
        invalid("marker too large")
    raw = open(mp, encoding="utf-8").read()
except Exception as e:
    emit("INVALID_BLOCK", "unreadable marker: " + type(e).__name__)
try:
    d = json.loads(raw)
    if not isinstance(d, dict):
        raise ValueError("not an object")
except Exception:
    invalid("malformed marker JSON")
if d.get("version") != 1 or d.get("kind") != "resource_gate":
    invalid("unsupported marker version/kind")
if str(d.get("slug", "")) != slug:
    invalid("marker slug mismatch")
try:
    if os.path.realpath(str(d.get("loopd", ""))) != os.path.realpath(loopd):
        invalid("marker loopd mismatch")
except Exception:
    invalid("marker loopd invalid")
if not isinstance(d.get("over"), list) or not d.get("over"):
    invalid("marker over list missing")
try:
    ce = int(d.get("created_epoch")); pid = int(d.get("pid")); ma = int(d.get("max_agents"))
    if ce <= 0 or pid <= 0 or ma <= 0:
        raise ValueError("bad metadata")
except Exception:
    invalid("marker metadata invalid")
now = time.time()
if ce > now + 60:
    invalid("marker timestamp in future")
age = max(0, now - ce)
over = ",".join(str(x) for x in d.get("over", [])[:4])
if age > ttl:
    emit("STALE", "stale resource marker age=%.0fs over=%s" % (age, over))
emit("ACTIVE_BLOCK", "resource gate active: over=%s age=%.0fs ttl=%ss" % (over, age, ttl))
PY
  ) || st="INVALID_BLOCK|marker inspection failed"
  st=$(printf '%s' "$st" | tail -n 1)
  status="${st%%|*}"; reason="${st#*|}"
  case "$status" in
    ACTIVE_BLOCK)
      R40_BLOCK_REASON="$reason"
      return 1;;
    STALE|INVALID_STALE)
      local rgrc=0 rgout=""
      rgout=$(python3 "$HA/ops.py" resources --max-agents "${PROBE_MAX_AGENTS:-4}" 2>&1) || rgrc=$?
      printf '%s\n' "$rgout" >> "$LOG"
      if [ "$rgrc" -ne 0 ]; then
        R40_BLOCK_REASON="stale marker resource recheck over threshold ($reason)"
        return 1
      fi
      if r40_marker_remove; then
        log "   R40 RESOURCE RECOVERED: stale marker cleared after resource recheck OK ($mp)"
        return 0
      fi
      R40_BLOCK_REASON="stale marker removal failed"
      return 1;;
    INVALID_BLOCK|FOREIGN_BLOCK|ERR|*)
      R40_BLOCK_REASON="${reason:-marker blocked}"
      return 1;;
  esac
}

r40_skip_stage(){
  local stage="$1" why="$2"
  log "   [agent] $stage = SKIPPED (resource gate: $why)"
  python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name "$stage" --status SKIPPED --detail "resource gate: $why" >/dev/null 2>&1
  if [ "$stage" = "validate" ]; then touch "$LOOPD/.validate-failed"; fi
}

routing_block(){
  cat <<EOF
METHODOLOGY ROUTING (binding). Do NOT read the ledgers top-to-bottom (47,429 lines).
Route: grep -n -i '<class>' $SKILL_INDEX   then   read_file(<ledger>, offset=<line-5>, limit=200)
Modular per-class files: $HA/knowledge/modular/<class>.md (+ <class>.index.md)

$(cat "$SKILL_CORE" 2>/dev/null)

CANONICAL PLAYBOOK — the curated skill IS on disk and you MUST use it (it was previously invisible
to this loop, which is why RXSS/stored XSS never got found):
  $VSKILL/SKILL.md                               <- entry point + Rule 0 / non-negotiables
  $VSKILL/vulnerabilities/xss.md                 <- per-context payload tables + impact tiers
  $VSKILL/references/advanced-recon.md          <- MASTER recon: stages R0-R8, box modes, file-class matrix, DONE gates
  $VSKILL/references/testing-payloads.md         <- concrete request templates

RETRIEVED KNOWLEDGE (queried by signal for THIS class — not a static list; from learning.py):
$(python3 "$HA/learning.py" retrieve --for "${CLASS:-generic}" --program "$HUNT_POLICY_CONFIG" 2>/dev/null | sed 's/^/  /' || echo "  (knowledge base empty for this class — record a gap rather than inventing a technique)")

FALSE-POSITIVE DISCIPLINE: before reporting, run the discriminators in
  $VSKILL/vulnerabilities/xss.md#false-positive-discriminators
A candidate is NOT a finding. Only an independent validator may promote it.
  $VSKILL/references/js-dom-sink-review.md       <- source->sink review for DOM XSS
  $VSKILL/vulnerabilities/{sqli,ssrf,idor-bac,csrf,file-upload,graphql,oauth,rce,lfi}.md
  $VSKILL/references/{waf-bypass,severity-escalation,false-positive-elimination,chaining}.md
  $VSKILL/scripts/                               <- 18 deterministic helpers, callable directly
For any class you touch: read the matching playbook file FIRST, then test. Do not quote the
playbook back — use its payload tables to fill a real request.

DETERMINISTIC RESULTS ALREADY ON DISK (do not re-discover, VERIFY and extend):
  $LOOPD/probes/refl-*.json    <- reflect_probe.py verdicts (context + metachar survival)
  $LOOPD/probes/stored.json    <- stored_probe.py verdicts (write->read-back as identity B)
  $LOOPD/probes/candidates.tsv <- rows the probes flagged; each is already in $LEADS
A probe verdict of CANDIDATE_XSS / CANDIDATE_ATTR_BREAKOUT / CANDIDATE_JS_STRING /
STORED_CANDIDATE means a real payload path exists. Your job is to confirm execution and reach
impact — not to re-run recon.

TURN DISCIPLINE (hard rule): you have a small budget. Max 15 turns on retrieval, and NEVER end a
pass with "measured negative" without (a) one executed request per candidate and (b) a negative
control. A class you only read about is NOT tested.

SUBCLASS CHECKLIST — a coarse class is NOT covered until each subclass has a verdict:
$(cat "$SUBCLASS" 2>/dev/null)
EOF
}

common_rules(){
  cat <<RULES
TARGET: $TARGET
SCOPE FILE: $SCOPE_TXT $([ -f "$SCOPE_TXT" ] && echo '(READ IT FIRST — it is authoritative)' || echo '(none supplied: treat ONLY this host as in scope, everything else OUT)')
$([ -f "$HOSTS_TXT" ] && echo "STRICT ALLOWLIST (read $HOSTS_TXT) — these hosts and ONLY these hosts may be
resolved, requested, port-scanned or fuzzed. NO wildcard subdomain enumeration or permutation guessing.
A host not on the list is OUT OF SCOPE; contacting it is a scope violation. Never do it.")
$([ -f "$EXCL_TXT" ] && { echo "EXCLUSIONS / NOISE (read $EXCL_TXT) — never report these, and never spend a cycle on
them beyond what is needed to prove a chain into a qualifying class:"; grep -E '^(EXCLUDE|PRIORITY|BLOCK)' "$EXCL_TXT" | sed 's/^/  /'; })
HARD RULES: non-destructive only. No DoS/DDoS, no brute force beyond a handful of probes, no social
engineering, never mutate real data. Any write requires operator sign-off. Unproven = lead, never a finding.
PACING: browser User-Agent, >=3 s between requests to the main host, bursts under 50 (Cloudflare 1015 risk).
EVIDENCE: every claim needs the exact request, the response, and a NEGATIVE CONTROL that must fail.
CREDENTIALS: if a stage needs an authenticated session / verified account to proceed (SMS-gated signup,
  MFA, login wall), STOP that line of work and write a JSON line to $STATE/credential-request.jsonl with
  {ts,need,why,endpoint,how_to_supply}. Do NOT guess or create accounts beyond the single permitted one.
SERVICE GUARD: never stop/restart/disable any systemd unit or kill processes; the operator manages the loop.
$([ -f "$STATE/OBJECTIVE.md" ] && { echo "OPERATOR OBJECTIVE (BINDING — read $STATE/OBJECTIVE.md in full before choosing work; it overrides the generic priority order):"; sed 's/^/  /' "$STATE/OBJECTIVE.md"; })
RULES
}

probe_opencode(){ command -v opencode >/dev/null 2>&1 || return 1; timeout 150 opencode run "Reply with exactly: OC_OK" >/dev/null 2>&1; }
probe_commandcode(){ command -v commandcode >/dev/null 2>&1 || return 1; timeout 45 commandcode -p 'ping' --max-turns 1 >/dev/null 2>&1; }
probe_hermes(){ command -v hermes >/dev/null 2>&1 || return 1; timeout 120 hermes -z "Reply with exactly: HB_OK" --yolo >/dev/null 2>&1; }
run_hermes(){ timeout 2400 hermes -z "$(cat "$1")" --yolo >> "$LOG" 2>&1; }   # H28 FIX: do NOT pin "-m commandcode/deepseek/deepseek-v4-flash --provider commandcode" (404s: "Beam 1.0 free period ended"); config.yaml default already = deepseek/deepseek-v4-flash @ commandcode
run_opencode(){ timeout 2400 opencode run "$(cat "$1")" -f "$LEADS" -f "$SKILL_CORE" >> "$LOG" 2>&1; }
run_commandcode(){ timeout 2400 commandcode -p "$(cat "$1")" --tools-all --permission-mode yolo --max-turns "${2:-80}" >> "$LOG" 2>&1; }

run_stage(){
  stop_check # run_stage <recon|hunt|chain|validate> <prompt-file> [turns]
  local stage="$1" pf="$2" turns="${3:-60}" rc=0
  if ! r40_gate_check; then
    r40_skip_stage "$stage" "$R40_BLOCK_REASON"
    return "$R40_SKIP_RC"
  fi
  if [ -n "${HUNT_NO_AGENT:-}" ]; then
    log "   [agent] $stage = DISABLED (HUNT_NO_AGENT) — failing closed"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name "$stage" --status FAILED --detail "no agent available (HUNT_NO_AGENT)" >/dev/null 2>&1
    return 1
  fi
  case "$stage" in
    recon|hunt)
      if probe_hermes; then log "   [agent] $stage = hermes"; run_hermes "$pf" "$turns" || rc=$?
      elif probe_opencode; then log "   [agent] $stage = opencode (hermes probe failed)"; run_opencode "$pf" || rc=$?
      else log "   [agent] $stage = NO AGENT AVAILABLE"; rc=1; fi ;;
    chain|validate)
      if probe_opencode; then log "   [agent] $stage = opencode"; run_opencode "$pf" || rc=$?
      elif probe_commandcode; then log "   [agent] $stage = commandcode (opencode probe failed)"; run_commandcode "$pf" "$turns" || rc=$?
      elif probe_hermes; then log "   [agent] $stage = hermes (fallback)"; run_hermes "$pf" "$turns" || rc=$?
      else log "   [agent] $stage = NO AGENT AVAILABLE"; rc=1; fi ;;
  esac
  if [ "$rc" -eq 0 ]; then
    # L8.2: validation success is NEVER recorded from the agent rc; phase_validate writes the
    # authoritative status after gate + reconciliation accounting.
    if [ "$stage" != "validate" ]; then
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name "$stage" --status OK --detail "agent stage returned 0" >/dev/null 2>&1
    fi
  else
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name "$stage" --status FAILED --detail "agent stage rc=$rc" >/dev/null 2>&1
  fi
  return "$rc"
}

phase_coverage(){
  log "=== PHASE coverage ($SLUG) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping coverage)"; return 0; fi
  local rc=0
  python3 "$HA/mk-coverage-generic.py" --slug "$SLUG" --next 15 ${HOSTS_FILE:+--hosts "$HOSTS_FILE"} >>"$LOG" 2>&1 || rc=$?
  log "   rc=$rc"
  local detail
  if ! detail=$(python3 - "$LOOPD/coverage.tsv" "$LOOPD/next-cells.txt" "$rc" <<'PY'
import os, sys
cov, nxt, rc = sys.argv[1], sys.argv[2], int(sys.argv[3])
def fail(msg):
    print("FAILED: " + msg); sys.exit(1)
if rc not in (0, 2):
    fail(f"coverage generator rc={rc}")
if not os.path.isfile(cov):
    fail("coverage evidence missing: coverage.tsv")
lines = [l for l in open(cov, encoding="utf-8", errors="replace").read().splitlines() if l.strip()]
if not lines:
    fail("coverage evidence empty/missing header")
rows = 0; bad = 0; untested = 0
statuses = set()
for i, l in enumerate(lines, 1):
    p = l.split("\t")
    if i == 1 and l.startswith("host\t"):
        if len(p) < 5:
            bad += 1
        continue
    if len(p) < 4:
        bad += 1; continue
    rows += 1
    st = p[4] if len(p) > 4 else ""
    statuses.add(st)
    if st in ("UNTESTED", "TESTING"):
        untested += 1
if bad:
    fail(f"coverage evidence malformed rows={bad}")
if rc == 2:
    if not os.path.isfile(nxt) or not open(nxt, errors="replace").read().strip():
        fail("partial coverage rc=2 but next-cells.txt missing/empty")
    if untested == 0:
        fail("partial coverage rc=2 but no UNTESTED/TESTING rows found")
    print(f"PARTIAL untested={untested} rows={rows} (next cells written)")
else:
    if untested:
        # rc=0 with untested rows is inconsistent evidence; require explicit partial signal
        fail(f"rc=0 but inventory still has untested={untested}")
    print(f"COMPLETE rows={rows}")
PY
  ); then
    log "   ERROR: coverage failed/incomplete — $detail"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name coverage --status FAILED --detail "$detail" >/dev/null 2>&1
    return 1
  fi
  log "   coverage: $detail"
  python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name coverage --status COMPLETED --detail "$detail" >/dev/null 2>&1
  return 0
}

# ---------------------------------------------------------------------------
# PHASE probes (DETERMINISTIC — no LLM).
# Added 2026-12-05 after an inspection found the loop had NO probe that ever sent a
# canary to a parameter: every xss row was minted from a URL *path*, jsdeep.py only
# harvested URLs, and grep for read-back/second-identity over the whole harness returned
# nothing. So RXSS was 0/217 and stored XSS was structurally undiscoverable.
# This phase runs the two verified primitives and writes machine verdicts. The agent
# stages then reason over real results instead of guessing what to try.
# ---------------------------------------------------------------------------
phase_probes(){
  log "=== PHASE probes (deterministic: reflection + stored) ==="
  [ "$DRY" = 1 ] && { log "   (dry-run: skipping probes)"; return 0; }
  local pdb="$LOOPD/probes"; mkdir -p "$pdb"
  local n=0 cand=0 attempted=0 completed=0 failed=0 blocked=0 skipped=0 fails=""
  local rc=0

  # 1. REFLECTION — every captured URL that already carries a query string.
  if [ -s "$SURF/urls.txt" ]; then
    local budget=$(( ${PROBE_MAX:-40} ))
    while IFS= read -r u; do
      [ "$budget" -le 0 ] && break
      case "$u" in *\?*=*) ;; *) continue;; esac      # needs ?k=v
      case "$u" in *js|*css|*png|*jpg|*svg|*woff*) continue;; esac
      local key; key=$(printf '%s' "$u" | sed -E 's#^https?://##; s#[^a-zA-Z0-9]#_#g' | cut -c1-110)
      local rrc=0 v=0
      attempted=$((attempted+1))
      timeout 180 python3 "$HA/reflect_probe.py" --url "$u" --delay "${PROBE_DELAY:-3}" \
        --max-requests 60 --out "$pdb/refl-$key.json" >>"$LOG" 2>&1 || rrc=$?
      if [ "$rrc" -ne 0 ]; then
        failed=$((failed+1)); fails="${fails}reflect_rc_${rrc} "; log "   probe FAILED: reflect_probe rc=$rrc -> $u"
      elif ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,list)" "$pdb/refl-$key.json" >/dev/null 2>&1; then
        failed=$((failed+1)); fails="${fails}reflect_result_missing_or_malformed "; log "   probe FAILED: reflect result missing/malformed -> $u"
      else
        completed=$((completed+1))
        v=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d if str(r.get('verdict','')).startswith('CANDIDATE')))" "$pdb/refl-$key.json" 2>/dev/null || echo 0)
      fi
      n=$((n+1)); cand=$((cand+v))
      [ "$v" -gt 0 ] && log "   REFLECTION CANDIDATE x$v -> $u"
      # seed the matrix so the agent inherits the verdict instead of re-guessing
      [ "$v" -gt 0 ] && printf '%s\t%s\t%s\t%s\n' "$TARGET" "$(printf '%s' "$u" | sed -E 's#^https?://[^/]+##; s#\?.*$##')" "GET" "xss" >> "$pdb/candidates.tsv"
      budget=$((budget-1))
      sleep "${PROBE_DELAY:-3}"
    done < <(shuf -n "${PROBE_URL_LIMIT:-40}" "$SURF/urls.txt" 2>/dev/null || head -40 "$SURF/urls.txt")
  fi

  # 2. STORED — only if the operator left a recipe (needs auth + write sign-off).
  local rec="$STATE/probe-recipe.json"
  if [ -f "$rec" ]; then
    if [ -f "$STATE/.probe-write-authorised" ]; then
      local src=0 sv=0
      attempted=$((attempted+1))
      timeout 300 python3 "$HA/stored_probe.py" --recipe "$rec" --authorised \
        --delay "${PROBE_DELAY:-3}" --out "$pdb/stored.json" >>"$LOG" 2>&1 || src=$?
      if [ "$src" -ne 0 ]; then
        failed=$((failed+1)); fails="${fails}stored_rc_${src} "; log "   probe FAILED: stored_probe rc=$src"
      elif ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,dict) and isinstance(d.get('results'),list)" "$pdb/stored.json" >/dev/null 2>&1; then
        failed=$((failed+1)); fails="${fails}stored_result_missing_or_malformed "; log "   probe FAILED: stored result missing/malformed"
      else
        completed=$((completed+1))
        sv=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d['results'] if r['verdict']=='STORED_CANDIDATE'))" "$pdb/stored.json" 2>/dev/null || echo 0)
        cand=$((cand+sv))
        [ "$sv" -gt 0 ] && log "   STORED CANDIDATE x$sv"
      fi
    else
      skipped=$((skipped+1)); log "   stored recipe present but no $STATE/.probe-write-authorised marker — skipping write path"
    fi
  fi

  # 3. DOM source->sink triage over the jsdeep JS corpus (no network; pure analysis).
  #    jsdeep.py only harvested URLs — it had no source->sink reasoning, so DOM XSS was
  #    keyword-grep. Every pair emitted here is a VERIFY lead, not a finding.
  local JSD="$STATE/evidence/jsdeep"
  if [ -d "$JSD" ] && ls "$JSD"/*.js >/dev/null 2>&1; then
    local drc=0
    attempted=$((attempted+1))
    timeout 300 python3 "$HA/dom_sink_scan.py" --js-dir "$JSD" --out "$pdb/domsinks.json" >>"$LOG" 2>&1 || drc=$?
    if [ "$drc" -ne 0 ] || ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,list)" "$pdb/domsinks.json" >/dev/null 2>&1; then
      failed=$((failed+1)); fails="${fails}domsink_rc_${drc}_or_bad_output "; log "   probe FAILED: dom_sink_scan rc=$drc or missing/malformed output"
      local live=0 tainted=0
    else
      completed=$((completed+1))
    local live tainted
    live=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d if r['verdict']=='CONCAT_LIVE_PAIR'))" "$pdb/domsinks.json" 2>/dev/null || echo 0)
    tainted=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d if r['verdict']=='TAINTED_SINK_PAIR'))" "$pdb/domsinks.json" 2>/dev/null || echo 0)
    log "   DOM pairs: ${live} concat-live / ${tainted} tainted (browser-verify before any claim)"
    # seed the live ones as leads — they are the DOM-XSS hunt queue
    python3 - "$pdb/domsinks.json" "$LEADS" <<'PY' >>"$LOG" 2>&1 || true
import json, sys, datetime
pairs = json.load(open(sys.argv[1]))
for r in pairs:
    if r["verdict"] in ("CONCAT_LIVE_PAIR", "TAINTED_SINK_PAIR"):
        line = {"ts": datetime.datetime.now().isoformat(),
                "asset": r["file"], "endpoint": r["snippet"][:110],
                "class": "dom_xss",
                "hypothesis": f"{r['sink']} reachable from {','.join(r['sources'])} in {r['file']}:{r['line']} — verify in browser",
                "next_test": "browser PoC: set the source, observe the sink node",
                "status": "open", "source": "dom_sink_scan"}
        open(sys.argv[2], "a").write(json.dumps(line) + "\n")
PY
    [ "$live" -gt 0 ] && log "   seeded $live DOM concat-live pair(s) into $LEADS"
    fi
  fi

  # 4. INJECTABLE TUPLES -> deterministic injection suite (SQLi/SSRF/SSTI/cmdi/NoSQL/LDAP).
  #    This is the recon->injection handover: tuples carry endpoint+method+carrier+param+sample,
  #    so the suite never restarts from guesswork.
  local trc=0
  attempted=$((attempted+1))
  python3 "$HA/mk_injectable_tuples.py" --urls "$SURF/urls.txt" --params "$SURF/params.txt" \
    ${HOSTS_TXT:+--allow "$HOSTS_TXT"} --out "$pdb/injectable-tuples.jsonl" >>"$LOG" 2>&1 || trc=$?
  if [ "$trc" -ne 0 ]; then
    failed=$((failed+1)); fails="${fails}tuples_rc_${trc} "; log "   probe FAILED: mk_injectable_tuples rc=$trc"
  elif [ -f "$pdb/injectable-tuples.jsonl" ] && ! python3 -c "import json,sys; [json.loads(l) for l in open(sys.argv[1]) if l.strip()]" "$pdb/injectable-tuples.jsonl" >/dev/null 2>&1; then
    failed=$((failed+1)); fails="${fails}tuples_malformed "; log "   probe FAILED: injectable-tuples.jsonl malformed"
  else
    completed=$((completed+1))
  fi
  if [ "$trc" -eq 0 ] && [ -s "$pdb/injectable-tuples.jsonl" ]; then
    local injflags="" ooburl=""
    [ "${PROBE_TIME:-0}" = "1" ] && injflags="--time"
    if [ "${PROBE_OOB:-1}" = "1" ]; then
      ooburl="http://127.0.0.1:${PROBE_OOB_PORT:-18931}"
      if ! curl -sf -m 3 "$ooburl/health" >/dev/null 2>&1; then
        nohup python3 "$HA/oob_collector.py" --port "${PROBE_OOB_PORT:-18931}" \
          --log "$LOOPD/oob-hits.jsonl" >>"$LOG" 2>&1 9>&- &
        sleep 1
        log "   OOB collector started on $ooburl (self-hosted, loopback)"
      fi
    fi
    if [ ! -f "$STATE/.probe-write-authorised" ]; then
      skipped=$((skipped+1)); log "   injection suite: skipped (suite issues POST families e.g. nosqli; requires $STATE/.probe-write-authorised)"
    else
    local irc=0 ic=0
    attempted=$((attempted+1))
    timeout 1200 python3 "$HA/run_injection_suite.py" --tuples "$pdb/injectable-tuples.jsonl" \
      --out "$pdb/injection.json" --leads "$LEADS" --max-tuples "${PROBE_INJ_MAX:-5}" \
      --delay "${PROBE_DELAY:-2}" ${ooburl:+--collector "$ooburl"} $injflags >>"$LOG" 2>&1 || irc=$?
    if [ "$irc" -ne 0 ]; then
      failed=$((failed+1)); fails="${fails}injection_suite_rc_${irc} "; log "   probe FAILED: run_injection_suite rc=$irc"
    elif ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,list)" "$pdb/injection.json" >/dev/null 2>&1; then
      failed=$((failed+1)); fails="${fails}injection_result_missing_or_malformed "; log "   probe FAILED: injection.json missing/malformed"
    else
      completed=$((completed+1))
      ic=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d if r.get('verdict')=='CANDIDATE'))" "$pdb/injection.json" 2>/dev/null || echo 0)
      cand=$((cand+ic))
      log "   injection suite: $(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))))" "$pdb/injection.json" 2>/dev/null || echo 0) module run(s), $ic candidate(s)"
    fi
    fi
  fi

  # R03 technology fingerprint — failure is VISIBLE (no silent || true)
  local fp_rc=0 fpn=0 fp_url="$TARGET"
  case "$fp_url" in http://*|https://*) ;; *) fp_url="https://$fp_url" ;; esac
  attempted=$((attempted+1))
  timeout 180 python3 "$HA/tech_fingerprint.py" --url "$fp_url/" --no-path-probe \
    --out "$pdb/fingerprint.json" >>"$LOG" 2>&1 || fp_rc=$?
  if [ "$fp_rc" -ne 0 ] || [ ! -s "$pdb/fingerprint.json" ] || ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,dict) and isinstance(d.get('components',[]),list)" "$pdb/fingerprint.json" >/dev/null 2>&1; then
    failed=$((failed+1)); fails="${fails}fingerprint_rc_${fp_rc}_or_bad_output "
    log "   fingerprint: FAILED (rc=$fp_rc) — see $LOG"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name fingerprint --status FAILED --detail "rc=$fp_rc" >/dev/null 2>&1
  else
    completed=$((completed+1))
    fpn=$(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1])).get('components',[])))" "$pdb/fingerprint.json" 2>/dev/null || echo 0)
    log "   fingerprint: $fpn component(s)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name fingerprint --status OK --detail "$fpn components" >/dev/null 2>&1
  fi

  # L1 -> L0 handoff: normalized + deduped + scope-filtered inventory, then specialist assignments
  local ircs=0 arc=0
  attempted=$((attempted+1))
  python3 "$HA/l0l1.py" inventory --loopd "$LOOPD" --urls "$SURF/urls.txt" \
    --params "$SURF/params.txt" --tuples "$pdb/injectable-tuples.jsonl" \
    --fingerprint "$pdb/fingerprint.json" ${HOSTS_TXT:+--allow "$HOSTS_TXT"} \
    --target "$TARGET" --out "$LOOPD/recon-inventory.json" >>"$LOG" 2>&1 || ircs=$?
  if [ "$ircs" -ne 0 ]; then
    failed=$((failed+1)); fails="${fails}inventory_rc_${ircs} "; log "   inventory: FAILED rc=$ircs"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name inventory --status FAILED --detail "rc=$ircs" >/dev/null 2>&1
  else
    completed=$((completed+1))
  fi
  attempted=$((attempted+1))
  python3 "$HA/l0l1.py" assign --loopd "$LOOPD" --inventory "$LOOPD/recon-inventory.json" \
    --target "$TARGET" --slug "$SLUG" --ledger >>"$LOG" 2>&1 || arc=$?
  if [ "$arc" -ne 0 ]; then
    failed=$((failed+1)); fails="${fails}assign_rc_${arc} "; log "   assign: FAILED rc=$arc"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name assign --status FAILED --detail "rc=$arc" >/dev/null 2>&1
  else
    completed=$((completed+1))
  fi

  # R02 provenance: every tuple records WHERE it was discovered (urls / js / crossjoin)
  if [ -s "$pdb/injectable-tuples.jsonl" ]; then
    local prc=0
    python3 "$HA/provenance_writer.py" --in "$pdb/injectable-tuples.jsonl" \
      --out "$pdb/provenance.jsonl" >>"$LOG" 2>&1 || prc=$?
    if [ "$prc" -ne 0 ]; then
      failed=$((failed+1)); fails="${fails}provenance_rc_${prc} "
      log "   provenance: FAILED rc=$prc"
    else
      log "   provenance: $(wc -l < "$pdb/provenance.jsonl" 2>/dev/null || echo 0) row(s)"
    fi
  fi

  # 5. AUTHORIZATION + RACE (only when the operator supplied identities for this target).
  #    Authz is not "a 401 appeared": it is an identity x object comparison with the allowed
  #    path as positive control. Race is a concurrency count, with the locked endpoint as control.
  local ACFG="$STATE/auth-config.json"
  if [ -f "$ACFG" ]; then
    local azrc=0 ac=0 az_blocked=0 azwhy=""
    attempted=$((attempted+1))
    timeout 900 python3 "$HA/authz_probe.py" --config "$ACFG" --out "$pdb/authz.json" --db 1 >>"$LOG" 2>&1 || azrc=$?
    azwhy=$(python3 -c "import json,sys
try:
 d=json.load(open(sys.argv[1]))
 print(str(d.get('reason',''))[:180])
except Exception:
 print('')" "$pdb/authz.json" 2>/dev/null || true)
    if [ "$azrc" -eq 3 ] || python3 -c "import json,sys
try:
 d=json.load(open(sys.argv[1]))
 sys.exit(0 if isinstance(d,dict) and (d.get('verdict')=='BLOCKED' or d.get('blocked')) else 1)
except Exception:
 sys.exit(1)" "$pdb/authz.json" >/dev/null 2>&1; then
      blocked=$((blocked+1)); az_blocked=1
      [ -n "$azwhy" ] || azwhy="invalid/unsafe auth configuration"
      log "   authz BLOCKED: $azwhy"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name authz --status BLOCKED --detail "$azwhy" >/dev/null 2>&1
    elif [ "$azrc" -ne 0 ] || ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,dict)" "$pdb/authz.json" >/dev/null 2>&1; then
      failed=$((failed+1)); fails="${fails}authz_rc_${azrc}_or_bad_output "; log "   probe FAILED: authz_probe rc=$azrc or missing/malformed output"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name authz --status FAILED --detail "authz_probe rc=$azrc or bad output" >/dev/null 2>&1
    else
      completed=$((completed+1))
      ac=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(d.get('candidates',0))" "$pdb/authz.json" 2>/dev/null || echo 0)
      cand=$((cand+ac))
      log "   authz: $ac candidate(s)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name authz --status COMPLETED --detail "candidates=$ac" >/dev/null 2>&1
    fi
    if [ "$az_blocked" = 1 ]; then
      blocked=$((blocked+1)); log "   race BLOCKED: auth-config invalid/blocked"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status BLOCKED --detail "auth-config invalid/blocked" >/dev/null 2>&1
    elif [ ! -f "$STATE/.probe-write-authorised" ]; then
      skipped=$((skipped+1)); log "   race: skipped (POST probes require $STATE/.probe-write-authorised)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status SKIPPED --detail "write-authorisation marker missing" >/dev/null 2>&1
    else
      local hrc=0; timeout 30 python3 "$HA/identity_config.py" has-race --config "$ACFG" >/dev/null 2>&1 || hrc=$?
      if [ "$hrc" -eq 3 ]; then
        blocked=$((blocked+1)); log "   race BLOCKED: auth-config invalid"
        python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status BLOCKED --detail "auth-config invalid" >/dev/null 2>&1
      elif [ "$hrc" -eq 1 ]; then
        skipped=$((skipped+1)); log "   race: skipped (no race identity binding configured)"
        python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status SKIPPED --detail "no race identity binding configured" >/dev/null 2>&1
      else
        local rrc2=0 rc_=no
        attempted=$((attempted+1))
        timeout 300 python3 "$HA/race_probe.py" --config "$ACFG" --i-authorise --out "$pdb/race.json" >>"$LOG" 2>&1 || rrc2=$?
        if [ "$rrc2" -eq 3 ]; then
          blocked=$((blocked+1)); log "   race BLOCKED: invalid/unsafe identity binding"
          python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status BLOCKED --detail "race identity binding invalid" >/dev/null 2>&1
        elif [ "$rrc2" -ne 0 ] || ! python3 -c "import json,sys;d=json.load(open(sys.argv[1]));assert isinstance(d,dict) and 'verdict' in d" "$pdb/race.json" >/dev/null 2>&1; then
          failed=$((failed+1)); fails="${fails}race_rc_${rrc2}_or_bad_output "; log "   probe FAILED: race_probe rc=$rrc2 or missing/malformed output"
          python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status FAILED --detail "race_probe rc=$rrc2 or bad output" >/dev/null 2>&1
        else
          completed=$((completed+1))
          rc_=$(python3 -c "import json,sys;print('yes' if json.load(open(sys.argv[1]))['verdict']=='CANDIDATE' else 'no')" "$pdb/race.json" 2>/dev/null || echo no)
          [ "$rc_" = "yes" ] && { cand=$((cand+1)); log "   race: CANDIDATE (double-spend demonstrated)"; }
          python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status COMPLETED --detail "candidate=$rc_" >/dev/null 2>&1
        fi
      fi
    fi
  else
    blocked=$((blocked+1)); log "   authz/race skipped: no $ACFG (credentials required — recorded as BLOCKED, not negative)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name authz --status BLOCKED --detail "auth-config missing" >/dev/null 2>&1
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name race --status BLOCKED --detail "auth-config missing" >/dev/null 2>&1
  fi

  # R40 resource gate: never start agent stages on a saturated host
  local r40rc=0 r40out=""
  r40out=$(python3 "$HA/ops.py" resources --max-agents "${PROBE_MAX_AGENTS:-4}" 2>&1) || r40rc=$?
  printf '%s\n' "$r40out" >> "$LOG"
  if [ "$r40rc" -ne 0 ]; then
    log "   RESOURCE GATE: host over threshold — writing resource-blocked marker"
    if ! r40_marker_create "$(r40_marker_path)" "$r40out" "$r40rc"; then
      failed=$((failed+1)); fails="${fails}r40_marker_create_failed "
    fi
  else
    if ! r40_marker_remove; then
      failed=$((failed+1)); fails="${fails}r40_marker_remove_failed "
    fi
  fi

  # Surface candidates to the agent stages as LEADS they must reproduce, not re-discover.
  if [ -s "$pdb/candidates.tsv" ]; then
    while IFS=$'\t' read -r tgt ep mth cls; do
      printf '{"ts":"%s","asset":"%s","endpoint":"%s","class":"%s","hypothesis":"deterministic probe returned a CANDIDATE; reproduce and confirm impact","next_test":"reflect_probe.py --payload","status":"open","source":"probe"}\n' \
        "$(date -Is)" "$tgt" "$ep" "$cls" >> "$LEADS"
    done < "$pdb/candidates.tsv"
    log "   seeded $(wc -l < "$pdb/candidates.tsv") probe candidate(s) into $LEADS"
  fi
  local pstatus=COMPLETED p_rc=0
  if [ "$failed" -gt 0 ]; then pstatus=FAILED; p_rc=1
  elif [ "$attempted" -eq 0 ]; then pstatus=SKIPPED; fi
  printf '{"ts":"%s","status":"%s","attempted":%d,"completed":%d,"failed":%d,"blocked":%d,"skipped":%d,"urls":%d,"candidates":%d,"fails":"%s"}\n' \
    "$(date -Is)" "$pstatus" "$attempted" "$completed" "$failed" "$blocked" "$skipped" "$n" "$cand" "$fails" > "$pdb/probe-status.json"
  printf '{"ts":"%s","urls":%d,"candidates":%d,"status":"%s","attempted":%d,"completed":%d,"failed":%d,"blocked":%d,"skipped":%d}\n' \
    "$(date -Is)" "$n" "$cand" "$pstatus" "$attempted" "$completed" "$failed" "$blocked" "$skipped" >> "$LOOPD/probe-history.jsonl"
  log "   probes: $pstatus attempted=$attempted completed=$completed failed=$failed blocked=$blocked skipped=$skipped urls=$n candidates=$cand fails='$fails'"
  python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name probes --status "$pstatus" --detail "attempted=$attempted completed=$completed failed=$failed blocked=$blocked skipped=$skipped fails=$fails" >/dev/null 2>&1
  return "$p_rc"
}

phase_surface(){
  log "=== PHASE surface-sweep ($TARGET) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping network sweep)"; return 0; fi
  local rc=0
  bash "$HA/surface-sweep.sh" "$TARGET" --slug "$SLUG" ${HOSTS_FILE:+--hosts "$HOSTS_FILE"} >>"$LOG" 2>&1 || rc=$?
  if [ "$rc" = 3 ]; then
    # EDGE BLOCK: preserve BLOCKED semantics (never FAILED/SKIPPED/COMPLETED).
    : > "$LOOPD/.blocked"
    log "   BLOCKED: estate unreachable (sweep rc=3) — stage=BLOCKED, downstream agent stages skipped"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name surface --status BLOCKED --detail "edge block (sweep rc=3)" >/dev/null 2>&1
    if ! pgrep -f "block-watch.sh --slug $SLUG" >/dev/null 2>&1; then
      nohup bash "$HA/block-watch.sh" --slug "$SLUG" ${HOSTS_FILE:+--hosts "$HOSTS_FILE"} \
        --interval 900 --max-interval 3600 --notify >>"$LOG" 2>&1 &
      log "   block-watch.sh started (canary every 15m, backs off to 60m) — Discord on recovery"
    fi
    return 3
  fi
  if [ "$rc" != 0 ]; then
    log "   ERROR: surface-sweep failed rc=$rc (unexpected)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name surface --status FAILED --detail "sweep rc=$rc" >/dev/null 2>&1
    return 1
  fi
  rm -f "$LOOPD/.blocked"
  # Required surface evidence: urls.txt must exist and be well-formed; params.txt must exist and be well-formed.
  local verr
  if ! verr=$(python3 - "$SURF/urls.txt" "$SURF/params.txt" <<'PY'
import os, re, sys
u, p = sys.argv[1], sys.argv[2]
if not os.path.isfile(u):
    print("urls.txt missing after sweep rc=0"); sys.exit(1)
urls = [l for l in open(u, encoding="utf-8", errors="replace").read().splitlines() if l.strip()]
bad = [l for l in urls if not re.match(r"^https?://[^\s/]+", l)]
if bad:
    print(f"urls.txt malformed lines={len(bad)}"); sys.exit(1)
if not os.path.isfile(p):
    print("params.txt missing after sweep rc=0"); sys.exit(1)
for l in open(p, encoding="utf-8", errors="replace").read().splitlines():
    if l.strip() and not re.match(r"^[A-Za-z_][A-Za-z0-9_.-]{0,80}$", l.strip()):
        print("params.txt malformed line"); sys.exit(1)
print(f"urls={len(urls)}")
PY
  ); then
    log "   ERROR: required surface evidence invalid — $verr (fail closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name surface --status FAILED --detail "evidence: $verr" >/dev/null 2>&1
    return 1
  fi
  log "=== PHASE jsdeep ($TARGET) ==="
  local jrc=0
  python3 "$HA/jsdeep.py" --target "$TARGET" --slug "$SLUG" >>"$LOG" 2>&1 || jrc=$?
  if [ "$jrc" != 0 ]; then
    log "   ERROR: jsdeep failed rc=$jrc"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name surface --status FAILED --detail "jsdeep rc=$jrc ($verr)" >/dev/null 2>&1
    return 1
  fi
  log "   surface: COMPLETED $verr"
  python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name surface --status COMPLETED --detail "$verr" >/dev/null 2>&1
  return 0
}

phase_auth(){
  log "=== PHASE auth (L5 authentication engine) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping auth probe)"; return 0; fi
  local asg="$LOOPD/assignments.jsonl" inv="$LOOPD/recon-inventory.json"
  if [ ! -s "$asg" ] || [ ! -s "$inv" ]; then
    log "   ERROR: missing assignments or inventory — refusing auth stage (no generic fallback)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status FAILED --detail "missing assignments/inventory" >/dev/null 2>&1
    return 1
  fi
  if ! python3 -c "
import json,sys; sys.path.insert(0, sys.argv[1]); import l0l1
inv=json.load(open(sys.argv[2])); allow=inv.get('scope',{}).get('allowlist') or []
if not allow and sys.argv[3]:
    allow=[l.strip().lower() for l in open(sys.argv[3]) if l.strip()]
s,e,a=l0l1.validate_inventory(inv, allow)
sys.exit(1 if (e or not allow) else 0)" "$HA" "$inv" "${HOSTS_FILE:-}" >/dev/null 2>&1; then
    log "   ERROR: recon-inventory failed validation — refusing auth stage"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status FAILED --detail "invalid recon-inventory" >/dev/null 2>&1
    return 1
  fi
  local nah
  if ! nah=$(python3 -c "import json,sys;print(sum(1 for l in open(sys.argv[1]) if l.strip() and json.loads(l).get('role')=='auth'))" "$asg" 2>/dev/null); then
    log "   ERROR: malformed assignments.jsonl — refusing auth stage (fail closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status FAILED --detail "malformed assignments" >/dev/null 2>&1
    return 1
  fi
  if [ "$nah" -eq 0 ]; then
    log "   auth: no authentication assignments — recorded OK (nothing assigned)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status OK --detail "no auth assignments" >/dev/null 2>&1
    return 0
  fi
  if [ ! -f "$STATE/.probe-write-authorised" ]; then
    log "   ERROR: auth probe issues POST requests; missing $STATE/.probe-write-authorised (operator sign-off)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status FAILED --detail "write-authorisation marker missing" >/dev/null 2>&1
    return 1
  fi
  local out="$LOOPD/auth-findings.json"
  rm -f "$out" "$out.unassigned.json"
  if python3 "$HA/auth_engine.py" probe --base "${AUTH_BASE:-http://$TARGET}" --evidence-prefix "$inv" --inventory "$inv" --out "$out" >>"$LOG" 2>&1; then
    python3 - "$out" "$inv" "$HA" <<'PY' >>"$LOG" 2>&1
import json, sys
sys.path.insert(0, sys.argv[3]); import l0l1
out, inv = sys.argv[1], sys.argv[2]
_inv = json.load(open(inv))
allow = _inv.get("scope", {}).get("allowlist") or []
_s, _e, _acc = l0l1.validate_inventory(_inv, allow)
paths = {e.get("path") for e in _acc}
fs = json.load(open(out))
a = [f for f in fs if f.get("endpoint") in paths]
u = [f for f in fs if f.get("endpoint") not in paths]
json.dump(a, open(out, "w"), indent=1)
json.dump(u, open(out + ".unassigned.json", "w"), indent=1)
print(f"[auth] assigned={len(a)} unassigned={len(u)}")
PY
    local nf; nf=$(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))))" "$out" 2>/dev/null || echo 0)
    log "   auth: $nah assigned endpoint(s), $nf finding(s) -> $out"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status OK --detail "$nf findings" >/dev/null 2>&1
    if EVGUARD_ALLOW_ISSUE=1 python3 "$HA/promote_auth.py" --loopd "$LOOPD" --base "${AUTH_BASE:-http://$TARGET}" \
         --control-base "${AUTH_CONTROL_BASE:-}" --evguard-root "${EVGUARD_ROOT:-$STATE/evguard}" >>"$LOG" 2>&1; then
      local np; np=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(f\"promoted={d['promoted_count']} rejected={len(d['rejected'])} dup={len(d['duplicates'])}\")" "$LOOPD/auth-promotion.json" 2>/dev/null || echo "promoted=?")
      log "   promote: $np"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name promote --status OK --detail "$np" >/dev/null 2>&1
    else
      log "   ERROR: auth promotion failed (stage FAILED)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name promote --status FAILED --detail "promotion failed" >/dev/null 2>&1
      return 1
    fi
  else
    log "   ERROR: auth engine failed (stage FAILED)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name auth --status FAILED --detail "probe failed" >/dev/null 2>&1
    return 1
  fi
}

phase_recon(){
  log "=== PHASE recon (hermes) ==="
  local inv="$LOOPD/recon-inventory.json"
  if [ ! -s "$inv" ]; then
    log "   ERROR: no recon-inventory.json — refusing to run recon without the inventory"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name recon --status FAILED --detail "missing inventory" >/dev/null 2>&1
    return 1
  fi
  local invchk
  if ! invchk=$(python3 "$HA/l0l1.py" validate --inventory "$inv" ${HOSTS_TXT:+--allow "$HOSTS_TXT"} 2>&1); then
    log "   ERROR: inventory validation failed: $invchk"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name recon --status FAILED --detail "inventory invalid" >/dev/null 2>&1
    return 1
  fi
  log "   inventory validated: $invchk"
  local p; p="$(common_rules)
You are the RECON stage of a generic per-target loop. Working dir: $STATE.
VALIDATED RECON INVENTORY (binding; $inv — consume these records, do not invent endpoints):
$(python3 "$HA/l0l1.py" summary --inventory "$inv" ${HOSTS_TXT:+--allow "$HOSTS_TXT"} 2>/dev/null)
Read: $SURF/* (ips, subdomains, httpx, headers, rootfiles, methods, dirs, urls, params, ports, js_urls)
and $LOOPD/jsdeep-leads.json (AST + source-map harvest).
Task: (1) list every NEW/changed host, endpoint, parameter, header anomaly, open port, fingerprint;
(2) for each, name the specific attack surface and the ONE most promising class;
(3) append one JSON line per lead to $LEADS {ts,asset,endpoint,class,hypothesis,next_test,status:\"open\"}.
Cap 20 leads, most promising first. No intrusive tests here.

$(routing_block)"
  printf '%s\n' "$p" > "$LOOPD/prompt-recon.txt"
  [ "$DRY" = 1 ] && { log "   (dry-run: prompt written)"; return 0; }
  local r40_rc=0
  run_stage recon "$LOOPD/prompt-recon.txt" 60 || r40_rc=$?
  if [ "$r40_rc" -eq "$R40_SKIP_RC" ]; then log "   (recon skipped — resource gate)"; return 0; fi
  if [ "$r40_rc" -ne 0 ]; then log "   (recon non-zero — failing stage)"; PHASE_FAIL="${PHASE_FAIL:-} recon"; return 1; fi
}

phase_hunt(){
  log "=== PHASE hunt (hermes) ==="
  if [ ! -s "$LOOPD/assignments.md" ]; then
    log "   ERROR: no orchestrator assignments ($LOOPD/assignments.md) — refusing to run a generic hunt"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name hunt --status FAILED --detail "no assignments" >/dev/null 2>&1
    return 1
  fi
  local p; p="$(common_rules)
ORCHESTRATOR ASSIGNMENTS (binding; also in $LOOPD/assignments.jsonl — work these first):
$(cat "$LOOPD/assignments.md" 2>/dev/null)

ROLE-SCOPED RECORDS (your own subset only; do not read other roles' files):
$(python3 "$HA/l0l1.py" subset --assignments "$LOOPD/assignments.jsonl" --role injection \
   --inventory "$LOOPD/recon-inventory.json" --out "$LOOPD/role-injection.jsonl" >/dev/null 2>&1; \
  wc -l < "$LOOPD/role-injection.jsonl" 2>/dev/null || echo 0) record(s) -> $LOOPD/role-injection.jsonl

You are the HUNT stage. Read $LOOPD/next-cells.txt (untested cells, most promising first) and the open
leads in $LEADS. PROBE CANDIDATES COME FIRST: every lead with source=probe (reflect_probe /
stored_probe / dom_sink_scan output in $LOOPD/probes/) is a machine-flagged candidate — reproduce it
and confirm impact BEFORE touching any generic cell. Generic cells only fill the remaining budget.
For EVERY cell you test, update its row in $COV IN PLACE (status -> TESTED_NO_ISSUE|CANDIDATE|BLOCKED +
evidence_path + reason). A row you did not change was not tested. Work the SUBCLASS checklist —
a coarse class is not covered until every subclass has a verdict.
EVIDENCE RULE (hard): a TESTED_NO_ISSUE closure must cite ONE executed request (method+URL+what came
back). 'I read the code / it looked safe / WAF 403' is BLOCKED or UNPROVEN, never a negative.
Append results to $CHAINS {ts,lead,request,response,control,observation,subclass,status}.

$(routing_block)"
  printf '%s\n' "$p" > "$LOOPD/prompt-hunt.txt"
  [ "$DRY" = 1 ] && { log "   (dry-run: prompt written)"; return 0; }
  local r40_rc=0
  run_stage hunt "$LOOPD/prompt-hunt.txt" 80 || r40_rc=$?
  if [ "$r40_rc" -eq "$R40_SKIP_RC" ]; then log "   (hunt skipped — resource gate)"; return 0; fi
  if [ "$r40_rc" -ne 0 ]; then log "   (hunt non-zero — failing stage)"; PHASE_FAIL="${PHASE_FAIL:-} hunt"; return 1; fi
}

phase_chain(){
  log "=== PHASE chain (L4/L7 deterministic orchestration) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping L4/L7 deterministic orchestration)"; return 0; fi
  # L4 deterministic business-logic + race orchestration (only when a validated auth-config input exists;
  # absent config keeps legacy no-op behavior for non-L4 targets/tests).
  local l4cfg="${L4_AUTH_CONFIG:-$STATE/auth-config.json}" l4rc=0 l4out
  if [ -f "$l4cfg" ]; then
    l4out=$(python3 "$HA/l4_logic.py" run --loopd "$LOOPD" \
            --scope-config "$HUNT_SCOPE_CONFIG" --policy-config "$HUNT_POLICY_CONFIG" \
            --auth-config "$l4cfg" 2>&1) || l4rc=$?
    printf '%s\n' "$l4out" >>"$LOG"
    if [ "$l4rc" -eq 3 ]; then
      log "   BLOCKED: L4 business-logic/race gate blocked (propagating fail-closed)"
      # Remove only the zero-byte scaffold created by hunt-loop; never delete findings.
      if [ -f "$LEADS" ] && [ ! -s "$LEADS" ]; then rm -f "$LEADS"; fi
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l4 --status BLOCKED --detail "L4 gate blocked" >/dev/null 2>&1
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name chain --status BLOCKED --detail "L4 gate blocked" >/dev/null 2>&1
      return 3
    elif [ "$l4rc" -ne 0 ]; then
      log "   ERROR: L4 gate failed (rc=$l4rc) — failing stage"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l4 --status FAILED --detail "L4 gate failed rc=$l4rc" >/dev/null 2>&1
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name chain --status FAILED --detail "L4 gate failed rc=$l4rc" >/dev/null 2>&1
      return 1
    else
      local l4d
      l4d=$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(f"gate={d.get("gate_status","?")} checks={d.get("checks",0)} candidates={d.get("candidates",0)} negative={d.get("negative",0)} inconclusive={d.get("inconclusive",0)}")' "$LOOPD/l4/status.json" 2>/dev/null || echo "completed")
      log "   l4: COMPLETED ($l4d)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l4 --status COMPLETED --detail "$l4d" >/dev/null 2>&1
    fi
  else
    log "   l4: SKIPPED (no validated auth-config input)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l4 --status SKIPPED --detail "no validated auth-config input" >/dev/null 2>&1
  fi
  local rc=0 out
  out=$(python3 "$HA/l7_chain.py" run --loopd "$LOOPD" \
        --scope-config "$HUNT_SCOPE_CONFIG" --policy-config "$HUNT_POLICY_CONFIG" --allow-empty 2>&1) || rc=$?
  printf '%s\n' "$out" >>"$LOG"
  if [ "$rc" -eq 0 ]; then
    local st detail
    st=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("gate_status","?"))' "$LOOPD/l7/status.json" 2>/dev/null || echo "?")
    detail=$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(f"gate={d.get("gate_status","?")} chains={d.get("chains",0)} eligible={d.get("eligible",0)} rejected={d.get("rejected",0)}")' "$LOOPD/l7/status.json" 2>/dev/null || echo "completed")
    if [ "$st" = "NO_INPUT" ]; then
      log "   chain: SKIPPED (no L7 inputs — not validation)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name chain --status SKIPPED --detail "no L7 inputs" >/dev/null 2>&1
    else
      log "   chain: COMPLETED ($detail)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name chain --status COMPLETED --detail "$detail" >/dev/null 2>&1
    fi
    return 0
  elif [ "$rc" -eq 3 ]; then
    log "   BLOCKED: L7 chain gate blocked (propagating fail-closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name chain --status BLOCKED --detail "L7 chain gate blocked" >/dev/null 2>&1
    return 3
  else
    log "   ERROR: L7 chain gate failed (rc=$rc) — failing stage"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name chain --status FAILED --detail "L7 chain gate failed rc=$rc" >/dev/null 2>&1
    return 1
  fi
}

phase_l6(){
  log "=== PHASE l6 (mobile/API security) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping l6)"; return 0; fi
  local inv="$LOOPD/recon-inventory.json" l6="$LOOPD/l6"
  local arts="${L6_ARTIFACTS:-$STATE/l6-artifacts}" schema="${L6_API_SCHEMA:-$STATE/api-schema.json}" acfg="${L6_AUTH_CONFIG:-$STATE/auth-config.json}"
  if [ ! -s "$inv" ]; then
    log "   ERROR: missing recon-inventory — l6 refused (no generic fallback)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status FAILED --detail "missing recon-inventory" >/dev/null 2>&1
    return 1
  fi
  if ! python3 -c "
import json,sys; sys.path.insert(0, sys.argv[3]); import l0l1
inv=json.load(open(sys.argv[1])); allow=inv.get('scope',{}).get('allowlist') or []
if not allow and sys.argv[2]: allow=[l.strip().lower() for l in open(sys.argv[2]) if l.strip()]
s,e,a=l0l1.validate_inventory(inv, allow)
sys.exit(1 if (e or not allow) else 0)" "$inv" "${HOSTS_FILE:-}" "$HA" >/dev/null 2>&1; then
    log "   ERROR: recon-inventory failed validation — l6 refused"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status FAILED --detail "invalid recon-inventory" >/dev/null 2>&1
    return 1
  fi
  mkdir -p "$l6"
  local artfound=""; artfound=$(ls "$arts"/*.apk "$arts"/*.ipa "$arts"/*.zip 2>/dev/null | head -1 || true)
  local have_schema=0; [ -s "$schema" ] && have_schema=1
  if [ -z "$artfound" ] && [ "$have_schema" = 0 ]; then
    log "   l6: SKIPPED (no mobile artifacts and no API schema) — validated inputs absent"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status SKIPPED --detail "no mobile artifacts / API schema" >/dev/null 2>&1
    return 0
  fi
  local have_acfg=0; local acfg_why=""
  if [ -f "$acfg" ]; then
    if python3 "$HA/identity_config.py" validate --config "$acfg" --purpose l6 >/dev/null 2>&1; then
      have_acfg=1
    else
      acfg_why=$(python3 "$HA/identity_config.py" validate --config "$acfg" --purpose l6 2>&1 | head -1 | sed 's/^\[BLOCKED\] identity_config: //' | cut -c1-160)
      [ -n "$acfg_why" ] || acfg_why="auth-config validation failed"
    fi
  fi
  if [ "$have_acfg" = 1 ]; then
    log "   l6: auth-config present ($acfg) — validated identity binding; identity-dependent tenant candidates enabled"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6-auth --status OK --detail "validated auth-config; identity-dependent candidates enabled" >/dev/null 2>&1
  else
    if [ -f "$acfg" ]; then
      log "   l6: auth-config invalid ($acfg) — $acfg_why; static-only analysis; identity-dependent testing BLOCKED"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6-auth --status BLOCKED --detail "auth-config invalid: $acfg_why" >/dev/null 2>&1
    else
      log "   l6: auth-config absent ($acfg) — static-only analysis; identity-dependent testing BLOCKED"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6-auth --status BLOCKED --detail "auth-config missing: authentication-dependent L6 testing blocked (static-only continued)" >/dev/null 2>&1
    fi
  fi
  if [ "${L6_REQUIRE_AUTH:-0}" = "1" ] && [ "$have_acfg" = 0 ]; then
    log "   l6: BLOCKED (L6_REQUIRE_AUTH=1 and auth-config missing or invalid)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status BLOCKED --detail "authentication-dependent analysis requested; auth-config missing or invalid" >/dev/null 2>&1
    return 0
  fi
  if [ "$have_acfg" = 0 ]; then acfg=""; fi
  if [ -n "$artfound" ]; then
    python3 "$HA/mobile_analyze.py" --artifact "$artfound" --out "$l6/mobile-findings.json" --evidence-prefix "$inv" >>"$LOG" 2>&1 || {
      log "   ERROR: mobile analysis failed (stage FAILED)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status FAILED --detail "mobile analysis failed" >/dev/null 2>&1
      return 1; }
  fi
  local acfg_args=()
  if [ -n "$acfg" ]; then acfg_args=(--auth-config "$acfg"); else acfg_args=(--static-only); fi
  python3 "$HA/api_ingest.py" --inventory "$inv" ${have_schema:+"--schema" "$schema"} --out-dir "$l6" --evidence-prefix "$inv" "${acfg_args[@]}" >>"$LOG" 2>&1 || {
    log "   ERROR: API ingest failed (stage FAILED)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status FAILED --detail "api ingest failed" >/dev/null 2>&1
    return 1; }
  local nf na
  nf=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['counts']['findings'])" "$l6/mobile-findings.json" 2>/dev/null || echo 0)
  na=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['counts']['endpoints'])" "$l6/api-surface.json" 2>/dev/null || echo 0)
  python3 "$HA/l6_queue.py" queue --loopd "$LOOPD" >>"$LOG" 2>&1 || {
    log "   ERROR: L6 candidate handoff failed (stage FAILED)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status FAILED --detail "candidate handoff failed" >/dev/null 2>&1
    return 1; }
  local nq; nq=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(f\"discovered={d['discovered']} queued={d['queued']} dup={d['duplicates_skipped']}\")" "$l6/queue.json" 2>/dev/null || echo "queued=?")
  log "   l6: mobile_findings=$nf api_endpoints=$na -> $l6 ($nq)"
  python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l6 --status COMPLETED --detail "mobile=$nf api=$na $nq" >/dev/null 2>&1
}

phase_l10(){
  log "=== PHASE l10 (coverage/learning feedback) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping l10)"; return 0; fi
  if [ -f "$LOOPD/.validate-failed" ]; then
    log "   refusing l10: validation stage failed in this pass (fail closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l10 --status SKIPPED --detail "validation failed in this pass" >/dev/null 2>&1
    return 1
  fi
  if python3 "$HA/l10.py" record --loopd "$LOOPD" --slug "$SLUG" --program "${L10_PROGRAM:-$SLUG}" \
       --allow "${HOSTS_FILE:-}" >>"$LOG" 2>&1; then
    local ns; ns=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(f\"validated={d['validated']} refused={d['refused']} learning={d['learning_written']}\")" "$LOOPD/l10-status.json" 2>/dev/null || echo "l10 done")
    log "   l10: $ns"
    # ---- R32: central coverage monitor -> queue sync (fail-closed) ----
    local mon_dir="$L10_MONITOR_DIR"
    local mon_files="coverage.json dashboard.json gaps.jsonl skills.json feedback.jsonl recommendations.jsonl monitor-status.json snapshot.json"
    local mon_present=0 mon_missing="" f
    if [ -d "$mon_dir" ]; then
      for f in $mon_files; do
        if [ -f "$mon_dir/$f" ]; then
          mon_present=$((mon_present+1))
        else
          mon_missing="${mon_missing}${f} "
        fi
      done
    fi
    if [ ! -d "$mon_dir" ] || [ "$mon_present" -eq 0 ]; then
      log "   l10 monitor artifacts absent — queue sync skipped (not a failure)"
    elif [ "$mon_present" -ne 8 ]; then
      log "   ERROR: partial l10 monitor artifacts in $mon_dir (missing: $mon_missing) — queue sync failed closed"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l10 --status FAILED --detail "partial l10 monitor artifacts" >/dev/null 2>&1
      return 1
    else
      local brc=0
      python3 "$HA/l10_queue_bridge.py" sync --out-dir "$mon_dir" --loopd "$LOOPD" --db "$HUNT_DB" --skills-dir "$VSKILL" >>"$LOG" 2>&1 || brc=$?
      if [ "$brc" -ne 0 ]; then
        log "   ERROR: l10 queue bridge failed rc=$brc (stage FAILED)"
        python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l10 --status FAILED --detail "l10 queue bridge failed rc=$brc" >/dev/null 2>&1
        return 1
      fi
      log "   l10 queue sync: OK"
    fi
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l10 --status OK --detail "$ns" >/dev/null 2>&1
  else
    log "   ERROR: l10 feedback failed (stage FAILED)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name l10 --status FAILED --detail "l10 failed" >/dev/null 2>&1
    return 1
  fi
}

phase_report(){
  log "=== PHASE report (L5.2 validated-finding reports) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping report generation)"; return 0; fi
  if [ -f "$LOOPD/.validate-failed" ]; then
    log "   refusing report: validation stage failed in this pass (fail closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name report --status SKIPPED --detail "validation failed in this pass" >/dev/null 2>&1
    return 1
  fi
  if python3 "$HA/report_gen.py" --loopd "$LOOPD" --slug "$SLUG" --out-dir "$LOOPD/reports" >>"$LOG" 2>&1; then
    local ng; ng=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(len(d['generated']))" "$LOOPD/report-status.json" 2>/dev/null || echo 0)
    log "   report: $ng draft(s) generated from validated findings"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name report --status OK --detail "$ng drafts" >/dev/null 2>&1
  else
    log "   ERROR: report generation failed (stage FAILED)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name report --status FAILED --detail "report_gen failed" >/dev/null 2>&1
    return 1
  fi
}

phase_validate(){
  log "=== PHASE validate (opencode) ==="
  rm -f "$LOOPD/.validate-failed"
  local p; p="$(common_rules)
You are the VALIDATION stage. Validate EVERY candidate in the queue — including all queued L6 candidates — and give each one a verdict (reproduced true/false, control_holds); no candidate may be silently dropped. For each: reproduce
end-to-end from a clean shell; run the negative control and show it FAILING; rule out static echo,
caching and your own session; grade against the program grid; write
$LOOPD/validations/<id>.json {id,asset,endpoint,class,severity,program,cvss,evidence,control,repro,impact,confidence,reproduced:true|false,control_holds:true|false,evidence_ref,read_only:true}.
L6 CANDIDATES (source=l6): read $LOOPD/l6/candidates.jsonl and its leads entries (source=l6 in $LEADS); independently validate EVERY queued candidate (use its candidate_id as the validation id and keep its evidence_ref) — do not skip any; no candidate may be silently dropped. Record a verdict (reproduced true/false, control_holds) for each.
LEAD CANDIDATES (non-L6): read $LOOPD/validation-manifest.jsonl; for EVERY manifest candidate either write validations/<candidate_id>.json with id=<candidate_id> and the manifest evidence_ref (same verdict fields), or record an explicit rejection/blocking with reason in $LOOPD/validation-dispositions.jsonl {candidate_id,status:REJECTED|BLOCKED,reason,evidence_ref}. No silent drops.
L7 CHAIN HANDOFF: if $LOOPD/l7/l8-handoff.jsonl exists, read it; independently validate EVERY required component finding and the complete chain candidate (its validation id=candidate_id, evidence_ref=handoff evidence_ref; add l7_chain_id). Do not treat a chain as validated unless every component and the complete chain are reproduced with a failing control. No chain may be silently dropped.
If it cannot be reproduced with a passing control, mark it unproven — do NOT inflate.

$(routing_block)"
  local VNONCE; VNONCE=$(python3 -c "import secrets;print(secrets.token_hex(12))")
  printf '%s\n' "$VNONCE" > "$LOOPD/.validate-nonce"
  p="${p}

RUN PROVENANCE: every validation record you write MUST include \"run_nonce\": \"${VNONCE}\"\nand \"reproduced\": true|false and \"control_holds\": true|false. Records without this run_nonce are refused by the signer."
  printf '%s\n' "$p" > "$LOOPD/prompt-validate.txt"
  [ "$DRY" = 1 ] && { log "   (dry-run: prompt written)"; return 0; }

  # L8.2 B1/B2: authenticated authoritative pre-validation snapshot OUTSIDE $LOOPD
  # ($STATE/.l8-authority/snapshot.json + snapshot.sig HMAC). Mandatory for the whole run.
  if ! python3 "$HA/candidate_contract.py" freeze --loopd "$LOOPD" >>"$LOG" 2>&1; then
    log "   ERROR: authoritative candidate snapshot failed (fail closed)"
    touch "$LOOPD/.validate-failed"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "authoritative snapshot failed" >/dev/null 2>&1
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  local SNAPID
  if ! SNAPID=$(python3 "$HA/candidate_contract.py" id --loopd "$LOOPD" 2>>"$LOG"); then
    log "   ERROR: authoritative snapshot authentication failed (fail closed)"
    touch "$LOOPD/.validate-failed"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "snapshot authentication failed" >/dev/null 2>&1
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  local r40_rc=0
  run_stage validate "$LOOPD/prompt-validate.txt" 60 || r40_rc=$?
  if [ "$r40_rc" -eq "$R40_SKIP_RC" ]; then
    log "   (validate skipped — resource gate; .validate-failed preserved fail-closed)"
    return 0
  fi
  if [ "$r40_rc" -ne 0 ]; then log "   (validate non-zero — failing stage)"; python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "validation agent stage failed" >/dev/null 2>&1; touch "$LOOPD/.validate-failed"; PHASE_FAIL="${PHASE_FAIL:-} validate"; return 1; fi

  # L5.3: generic signer runs ONLY here (validation stage), after the independent validator wrote
  # reproduction/control evidence. Hunt/recon stages never sign. Auth records keep their L5.2 path.
  python3 "$HA/generic_sign.py" auto --loopd "$LOOPD" --validator-id "${VALIDATOR_ID:-validator:validate-stage}" --nonce-file "$LOOPD/.validate-nonce" >>"$LOG" 2>&1 \
    || log "   (generic signing step returned non-zero — unsigned records will be refused by the gate)"

  # L8.2: gate.py rungate is the single authoritative gate. It distinguishes signed PASS, accounted
  # NEGATIVE verdicts (not promotion-eligible), and hard REFUSALS; any hard refusal/malformed record
  # exits nonzero and fails the validation stage. No CLI downgrade loop (validate_gate CLI is strict).
  rm -f "$LOOPD/gate-passed.txt"
  if ! python3 "$HA/gate.py" rungate --loopd "$LOOPD" >>"$LOG" 2>&1; then
    local gr; gr=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(f\"refused={d.get('refused',0)} negative={d.get('negative',0)} records={d.get('records',0)}\")" "$LOOPD/validation-status.json" 2>/dev/null || echo "status unavailable")
    log "   ERROR: signed gate failed (fail closed: hard refusal or gate error; $gr)"
    rm -f "$LOOPD/gate-passed.txt"
    touch "$LOOPD/.validate-failed"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "gate refused/hard failure ($gr)" >/dev/null 2>&1
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  # B2: L6 reconciliation ALWAYS runs (never skipped because candidates file is missing);
  # l6_queue uses the authoritative snapshot when present and fails closed on inventory tamper.
  if ! python3 "$HA/l6_queue.py" reconcile --loopd "$LOOPD" --require-snapshot --snapshot-id "$SNAPID" >>"$LOG" 2>&1; then
    log "   ERROR: L6 candidate handoff incomplete/tampered — fail closed"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "L6 candidates missing/invalid/tampered validation records" >/dev/null 2>&1
    touch "$LOOPD/.validate-failed"
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  local l6exp; l6exp=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(d.get('l6',{}).get('count',0))" "$STATE/.l8-authority/snapshot.json" 2>/dev/null || echo 0)
  if [ -d "$LOOPD/l6" ] || [ "$l6exp" != "0" ]; then
    if ! python3 "$HA/l6_queue.py" account --loopd "$LOOPD" >>"$LOG" 2>&1; then
      log "   ERROR: L6 accounting failed (fail closed)"
      python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "L6 accounting failed" >/dev/null 2>&1
      touch "$LOOPD/.validate-failed"
      PHASE_FAIL="${PHASE_FAIL:-} validate"
      return 1
    fi
  fi
  # B1: lead manifest reconciliation ALWAYS runs against the authoritative snapshot;
  # missing/deleted/truncated manifest or post-snapshot lead changes fail closed here.
  if ! python3 "$HA/candidate_contract.py" reconcile --loopd "$LOOPD" --require-snapshot --snapshot-id "$SNAPID" >>"$LOG" 2>&1; then
    log "   ERROR: lead candidate handoff incomplete/tampered — fail closed"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "lead candidates missing/invalid/tampered validation or disposition" >/dev/null 2>&1
    touch "$LOOPD/.validate-failed"
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  if ! python3 "$HA/candidate_contract.py" summary --loopd "$LOOPD" --require-snapshot --snapshot-id "$SNAPID" >>"$LOG" 2>&1; then
    log "   ERROR: validation accounting inconsistent or incomplete (fail closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "validation accounting inconsistent" >/dev/null 2>&1
    touch "$LOOPD/.validate-failed"
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  # L7: eligible chains require independent signed validation of every component and complete chain.
  if ! python3 "$HA/l7_chain.py" verify-l8 --loopd "$LOOPD" --scope-config "$HUNT_SCOPE_CONFIG" --policy-config "$HUNT_POLICY_CONFIG" >>"$LOG" 2>&1; then
    log "   ERROR: L7 chain handoff not independently validated (fail closed)"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status FAILED --detail "L7 chain handoff not independently validated" >/dev/null 2>&1
    touch "$LOOPD/.validate-failed"
    PHASE_FAIL="${PHASE_FAIL:-} validate"
    return 1
  fi
  # Stage honesty: authoritative status AFTER gate + reconciliation + accounting.
  local vst; vst=$(python3 - "$LOOPD/validation-summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(json.dumps({"records": d["records"], "discovered": d["discovered"], "validated": d["validated"],
                  "negative": d["negative"], "rejected": d["rejected"], "blocked": d["blocked"],
                  "failed": d["failed"], "promoted": d["promoted"]}))
PY
)
  local nrec; nrec=$(printf '%s' "$vst" | python3 -c "import json,sys;print(json.load(sys.stdin)['records'])")
  local ndisc; ndisc=$(printf '%s' "$vst" | python3 -c "import json,sys;print(json.load(sys.stdin)['discovered'])")
  local detail; detail=$(printf '%s' "$vst" | python3 -c "import json,sys;d=json.load(sys.stdin);print(f\"discovered={d['discovered']} validated={d['validated']} negative={d['negative']} rejected={d['rejected']} blocked={d['blocked']} failed={d['failed']} promoted={d['promoted']}\")")
  if [ "$nrec" = "0" ] && [ "$ndisc" = "0" ]; then
    log "   validate: SKIPPED (no candidates or validation records) — $detail"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status SKIPPED --detail "no candidates or validation records; $detail" >/dev/null 2>&1
  else
    log "   validate: COMPLETED — $detail"
    python3 "$HA/l0l1.py" stage --loopd "$LOOPD" --name validate --status COMPLETED --detail "$detail" >/dev/null 2>&1
  fi
  for f in $(cat "$LOOPD/gate-passed.txt" 2>/dev/null); do
    [ -e "$f" ] || continue
    gated=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('gate',''))" "$f" 2>/dev/null || echo "")
    if [ "$gated" = "REFUSED_SELF_GRADE" ]; then
      log "   $(basename "$f") gated -> held as lead (no notify)"
      echo "{\"ts\":\"$(date -Is)\",\"file\":\"$f\",\"reason\":\"gate refusal: insufficient evidence\"}" >> "$HELD"
      continue
    fi
    sev=$(python3 -c "import json,sys;print(str(json.load(open(sys.argv[1])).get('severity','')).lower())" "$f" 2>/dev/null || echo "")
    id=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('id','?'))" "$f" 2>/dev/null || echo "?")
    case "$sev" in
      *high*|*critical*) log "   $id ($sev) validated -> Exploited&Ready gate decides (no chat from this stage)"
        # NOTIFICATION POLICY (2026-11-19): report-pdf.sh self-gates — a validated record is a LEAD and
        # is refused unless it is executed end-to-end with a PoC artefact on disk.
        bash "$HA/notify-policy.sh" finding "$f" "🔥 **$id** ($sev) — EXPLOITED & READY TO SUBMIT ($SLUG). Report PDF attached." >>"$LOG" 2>&1 \
          || bash "$HA/notify-policy.sh" suppress "$f" lead "$id ($sev) validated, not executed end-to-end" >>"$LOG" 2>&1 || true ;;
      *) [ -n "$sev" ] && { log "   $id = $sev (held)"; echo "{\"ts\":\"$(date -Is)\",\"file\":\"$f\",\"severity\":\"$sev\"}" >> "$HELD"; } ;;
    esac
  done
  # QUIET MODE: cycle health goes to the LOCAL log only (no Discord).
  bash "$HA/cycle-report.sh" "$SLUG" --no-send >>"$LOG" 2>&1 || true
  # Discord fires ONLY on a validated qualifying bug or an auth-session request.
  bash "$HA/alert-only.sh" "$SLUG" >>"$LOG" 2>&1 || true
}

stop_check
IFS=',' read -ra WANT <<< "$PHASES"
log "=== $SLUG LOOP PASS START (target=$TARGET, phases=$PHASES) ==="
for ph in "${WANT[@]}"; do
  stop_check
  if [ "$RESUME" = 1 ]; then
    stop_check
    if phase_stage_name "$ph" >/dev/null 2>&1 && resume_phase_complete "$ph"; then
      log "   resume: phase '$ph' checkpoint COMPLETE — skipping"
      continue
    else
      log "   resume: phase '$ph' checkpoint not COMPLETE — executing (fail closed)"
    fi
  fi
  stop_check
  case "$ph" in
    recon|hunt|chain|validate)
      # Never run an agent stage while the estate is dropping our packets: the findings would be
      # fabricated by silence, and the traffic only deepens the ban.
      if [ -f "$LOOPD/.blocked" ]; then log "   skipping phase '$ph' — edge block in effect (recovery: block-watch.sh)"; continue; fi;;
  esac
  case "$ph" in
    recon|hunt|validate)
      # R40: skip actual agent stages only; deterministic stages are not gated here.
      if ! r40_gate_check; then
        log "   skipping phase '$ph' — resource gate: $R40_BLOCK_REASON"
        r40_skip_stage "$ph" "$R40_BLOCK_REASON"
        continue
      fi;;
  esac
  case "$ph" in
    coverage) CLASS=coverage;; surface) CLASS=recon;; probes) CLASS=injection;;
    recon) CLASS=recon;; auth) CLASS=authentication;; hunt) CLASS=injection;;
    chain) CLASS=logic;; validate) CLASS=validation;; report) CLASS=reporting;;
    l6) CLASS=api;; l10) CLASS=coverage;; esac
  export CLASS
  ph_rc=0
  case "$ph" in
    coverage) phase_coverage || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} coverage";;
    surface)
      phase_surface || ph_rc=$?
      if [ "$ph_rc" -eq 3 ]; then
        log "   ABORT: surface BLOCKED (edge block) — skipping remaining phases"
        break
      fi
      [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} surface"
      ;;
    probes)   phase_probes || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} probes";;
    auth)     phase_auth || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} auth";;
    recon)    phase_recon || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} recon";;
    hunt)     phase_hunt || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} hunt";;
    chain)    phase_chain || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} chain";;
    validate) phase_validate || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} validate";;
    report)   phase_report || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} report";;
    l6)       phase_l6 || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} l6";;
    l10)      phase_l10 || ph_rc=$?; [ "$ph_rc" -ne 0 ] && PHASE_FAIL="${PHASE_FAIL:-} l10";;
    *) log "   unknown phase '$ph'"; ph_rc=1;;
  esac
  stop_check
  checkpoint_maybe_set "$ph" "$ph_rc"
  if [ -n "${PHASE_FAIL:-}" ]; then
    if [ "$ph" = "validate" ]; then
      log "   ABORT: validation failed — skipping remaining phases (fail-fast, L8.2)"
    else
      log "   ABORT: required phase '$ph' failed — skipping remaining phases (fail-fast, L0)"
    fi
    break
  fi
done
log "=== $SLUG LOOP PASS END ==="
# Surface the edge-block to the supervisor so it backs off instead of re-running the pass
# every 20m into a black hole.
[ -f "$LOOPD/.blocked" ] && exit 3
if [ -n "${PHASE_FAIL:-}" ]; then log "=== LOOP PASS FAILED:$PHASE_FAIL ==="; exit 2; fi
exit 0
