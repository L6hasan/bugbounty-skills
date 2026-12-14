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
#                     [--dry-run]
set -uo pipefail
export PATH="/root/.hermes/hermes-agent/.hermes/bin:/root/go/bin:/usr/local/bin:/root/.local/bin:/usr/bin:/bin:${PATH:-}"

# gct <grep-args...> — like `grep -c` but ALWAYS yields exactly one integer.
# `$(grep -c X f || echo 0)` is a trap: grep -c prints "0" AND exits 1 on no match,
# so the fallback appends a second 0 -> "0\n0" -> "[ 0\n0 -gt 0 ]: integer expression expected".
gct(){ local n; n=$(grep -c "$@" 2>/dev/null); printf '%s' "${n:-0}"; }


TARGET=""; SLUG=""; SCOPE=""; PHASES="coverage,surface,probes,recon,hunt,chain,validate"; DRY=0

# ---- P0 SAFETY: operator stop switch (fail closed, never auto-resume) ----
STOP_FILE="${HUNT_STOP_FILE:-/root/state/STOP}"
export HUNT_STOP_FILE="$STOP_FILE"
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
    *) echo "unknown arg: $1"; exit 2;;
  esac
done
[ -n "$TARGET" ] || { echo "usage: hunt-loop.sh --target <host> [...]"; exit 2; }
[ -n "$SLUG" ] || SLUG="$(printf '%s' "$TARGET" | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9]/-/g')"
HA=/root/hackbot-architecture
STATE=/root/state/recon/$SLUG; SURF=$STATE/surface; DEL=$STATE/delta; LOGD=$STATE/logs
LOOPD=$STATE/loop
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

probe_opencode(){ timeout 150 opencode run "Reply with exactly: OC_OK" >/dev/null 2>&1; }
probe_commandcode(){ timeout 45 commandcode -p 'ping' --max-turns 1 >/dev/null 2>&1; }
probe_hermes(){ timeout 120 hermes -z "Reply with exactly: HB_OK" --yolo >/dev/null 2>&1; }
run_hermes(){ timeout 2400 hermes -z "$(cat "$1")" --yolo >> "$LOG" 2>&1; }   # H28 FIX: do NOT pin "-m commandcode/deepseek/deepseek-v4-flash --provider commandcode" (404s: "Beam 1.0 free period ended"); config.yaml default already = deepseek/deepseek-v4-flash @ commandcode
run_opencode(){ timeout 2400 opencode run "$(cat "$1")" -f "$LEADS" -f "$SKILL_CORE" >> "$LOG" 2>&1; }
run_commandcode(){ timeout 2400 commandcode -p "$(cat "$1")" --tools-all --permission-mode yolo --max-turns "${2:-80}" >> "$LOG" 2>&1; }

run_stage(){
  stop_check # run_stage <recon|hunt|chain|validate> <prompt-file> [turns]
  local stage="$1" pf="$2" turns="${3:-60}"
  case "$stage" in
    recon|hunt)
      if probe_hermes; then log "   [agent] $stage = hermes"; run_hermes "$pf" "$turns"
      elif probe_opencode; then log "   [agent] $stage = opencode (hermes probe failed)"; run_opencode "$pf"
      else log "   [agent] $stage = NO AGENT AVAILABLE"; return 1; fi ;;
    chain|validate)
      if probe_opencode; then log "   [agent] $stage = opencode"; run_opencode "$pf"
      elif probe_commandcode; then log "   [agent] $stage = commandcode (opencode probe failed)"; run_commandcode "$pf" "$turns"
      elif probe_hermes; then log "   [agent] $stage = hermes (fallback)"; run_hermes "$pf" "$turns"
      else log "   [agent] $stage = NO AGENT AVAILABLE"; return 1; fi ;;
  esac
}

phase_coverage(){ log "=== PHASE coverage ($SLUG) ==="; python3 "$HA/mk-coverage-generic.py" --slug "$SLUG" --next 15 ${HOSTS_FILE:+--hosts "$HOSTS_FILE"} >>"$LOG" 2>&1; log "   rc=$?"; }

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
  local n=0 cand=0

  # 1. REFLECTION — every captured URL that already carries a query string.
  if [ -s "$SURF/urls.txt" ]; then
    local budget=$(( ${PROBE_MAX:-40} ))
    while IFS= read -r u; do
      [ "$budget" -le 0 ] && break
      case "$u" in *\?*=*) ;; *) continue;; esac      # needs ?k=v
      case "$u" in *js|*css|*png|*jpg|*svg|*woff*) continue;; esac
      local key; key=$(printf '%s' "$u" | sed -E 's#^https?://##; s#[^a-zA-Z0-9]#_#g' | cut -c1-110)
      timeout 180 python3 "$HA/reflect_probe.py" --url "$u" --delay "${PROBE_DELAY:-3}" \
        --max-requests 60 --out "$pdb/refl-$key.json" >>"$LOG" 2>&1
      local v; v=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d if str(r.get('verdict','')).startswith('CANDIDATE')))" "$pdb/refl-$key.json" 2>/dev/null || echo 0)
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
      timeout 300 python3 "$HA/stored_probe.py" --recipe "$rec" --authorised \
        --delay "${PROBE_DELAY:-3}" --out "$pdb/stored.json" >>"$LOG" 2>&1
      local sv; sv=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d['results'] if r['verdict']=='STORED_CANDIDATE'))" "$pdb/stored.json" 2>/dev/null || echo 0)
      cand=$((cand+sv))
      [ "$sv" -gt 0 ] && log "   STORED CANDIDATE x$sv"
    else
      log "   stored recipe present but no $STATE/.probe-write-authorised marker — skipping write path"
    fi
  fi

  # 3. DOM source->sink triage over the jsdeep JS corpus (no network; pure analysis).
  #    jsdeep.py only harvested URLs — it had no source->sink reasoning, so DOM XSS was
  #    keyword-grep. Every pair emitted here is a VERIFY lead, not a finding.
  local JSD="$STATE/evidence/jsdeep"
  if [ -d "$JSD" ] && ls "$JSD"/*.js >/dev/null 2>&1; then
    timeout 300 python3 "$HA/dom_sink_scan.py" --js-dir "$JSD" --out "$pdb/domsinks.json" >>"$LOG" 2>&1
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

  # 4. INJECTABLE TUPLES -> deterministic injection suite (SQLi/SSRF/SSTI/cmdi/NoSQL/LDAP).
  #    This is the recon->injection handover: tuples carry endpoint+method+carrier+param+sample,
  #    so the suite never restarts from guesswork.
  python3 "$HA/mk_injectable_tuples.py" --urls "$SURF/urls.txt" --params "$SURF/params.txt" \
    ${HOSTS_TXT:+--allow "$HOSTS_TXT"} --out "$pdb/injectable-tuples.jsonl" >>"$LOG" 2>&1
  if [ -s "$pdb/injectable-tuples.jsonl" ]; then
    local injflags="" ooburl=""
    [ "${PROBE_TIME:-0}" = "1" ] && injflags="--time"
    if [ "${PROBE_OOB:-1}" = "1" ]; then
      ooburl="http://127.0.0.1:${PROBE_OOB_PORT:-18931}"
      if ! curl -sf -m 3 "$ooburl/health" >/dev/null 2>&1; then
        nohup python3 "$HA/oob_collector.py" --port "${PROBE_OOB_PORT:-18931}" \
          --log "$LOOPD/oob-hits.jsonl" >>"$LOG" 2>&1 &
        sleep 1
        log "   OOB collector started on $ooburl (self-hosted, loopback)"
      fi
    fi
    timeout 1200 python3 "$HA/run_injection_suite.py" --tuples "$pdb/injectable-tuples.jsonl" \
      --out "$pdb/injection.json" --leads "$LEADS" --max-tuples "${PROBE_INJ_MAX:-5}" \
      --delay "${PROBE_DELAY:-2}" ${ooburl:+--collector "$ooburl"} $injflags >>"$LOG" 2>&1
    local ic; ic=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sum(1 for r in d if r.get('verdict')=='CANDIDATE'))" "$pdb/injection.json" 2>/dev/null || echo 0)
    cand=$((cand+ic))
    log "   injection suite: $(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))))" "$pdb/injection.json" 2>/dev/null || echo 0) module run(s), $ic candidate(s)"
  fi

  # R03 technology fingerprint (routes known-CVE work; safe no-op when unreachable)
  timeout 180 python3 "$HA/tech_fingerprint.py" --url "http://$TARGET/" --no-path-probe \
    --out "$pdb/fingerprint.json" >>"$LOG" 2>&1 || true
  if [ -s "$pdb/fingerprint.json" ]; then
    log "   fingerprint: $(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1])).get('components',[])))" "$pdb/fingerprint.json" 2>/dev/null || echo 0) component(s)"
  fi

  # R02 provenance: every tuple records WHERE it was discovered (urls / js / crossjoin)
  if [ -s "$pdb/injectable-tuples.jsonl" ]; then
    python3 - "$pdb/injectable-tuples.jsonl" "$pdb/provenance.jsonl" <<'PROV' >>"$LOG" 2>&1 || true
import json, sys, datetime
src, out = sys.argv[1], sys.argv[2]
n = 0
with open(out, "w") as fh:
    for line in open(src, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            t = json.loads(line)
        except Exception:
            continue
        fh.write(json.dumps({"ts": datetime.datetime.now().isoformat(),
                             "host": t.get("host"), "path": t.get("path"),
                             "param": t.get("param"), "method": t.get("method"),
                             "carrier": t.get("carrier"),
                             "source": t.get("source", "unknown"),
                             "scope": t.get("scope", "unknown")}) + "\n")
        n += 1
print(f"provenance rows: {n}")
PROV
    log "   provenance: $(wc -l < "$pdb/provenance.jsonl" 2>/dev/null || echo 0) row(s)"
  fi

  # 5. AUTHORIZATION + RACE (only when the operator supplied identities for this target).
  #    Authz is not "a 401 appeared": it is an identity x object comparison with the allowed
  #    path as positive control. Race is a concurrency count, with the locked endpoint as control.
  local ACFG="$STATE/auth-config.json"
  if [ -f "$ACFG" ]; then
    timeout 900 python3 "$HA/authz_probe.py" --config "$ACFG" --out "$pdb/authz.json" --db 1 >>"$LOG" 2>&1
    local ac; ac=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(d.get('candidates',0))" "$pdb/authz.json" 2>/dev/null || echo 0)
    cand=$((cand+ac))
    log "   authz: $ac candidate(s)"
    if python3 -c "import json,sys;c=json.load(open(sys.argv[1]));sys.exit(0 if c.get('race_vuln_endpoint') else 1)" "$ACFG" 2>/dev/null; then
      timeout 300 python3 "$HA/race_probe.py" --config "$ACFG" --i-authorise --out "$pdb/race.json" >>"$LOG" 2>&1
      local rc_; rc_=$(python3 -c "import json,sys;print('yes' if json.load(open(sys.argv[1]))['verdict']=='CANDIDATE' else 'no')" "$pdb/race.json" 2>/dev/null || echo no)
      [ "$rc_" = "yes" ] && { cand=$((cand+1)); log "   race: CANDIDATE (double-spend demonstrated)"; }
    fi
  else
    log "   authz/race skipped: no $ACFG (credentials required — recorded as BLOCKED, not negative)"
  fi

  # R40 resource gate: never start agent stages on a saturated host
  if ! python3 "$HA/ops.py" resources --max-agents "${PROBE_MAX_AGENTS:-4}" >>"$LOG" 2>&1; then
    log "   RESOURCE GATE: host over threshold — skipping agent stages this pass"
    : > "$LOOPD/.resource_blocked"
  else
    rm -f "$LOOPD/.resource_blocked"
  fi

  log "   probes: $n reflection URL(s) tested, $cand candidate(s)"
  printf '{"ts":"%s","urls":%d,"candidates":%d}\n' "$(date -Is)" "$n" "$cand" >> "$LOOPD/probe-history.jsonl"
  # Surface candidates to the agent stages as LEADS they must reproduce, not re-discover.
  if [ -s "$pdb/candidates.tsv" ]; then
    while IFS=$'\t' read -r tgt ep mth cls; do
      printf '{"ts":"%s","asset":"%s","endpoint":"%s","class":"%s","hypothesis":"deterministic probe returned a CANDIDATE; reproduce and confirm impact","next_test":"reflect_probe.py --payload","status":"open","source":"probe"}\n' \
        "$(date -Is)" "$tgt" "$ep" "$cls" >> "$LEADS"
    done < "$pdb/candidates.tsv"
    log "   seeded $(wc -l < "$pdb/candidates.tsv") probe candidate(s) into $LEADS"
  fi
  return 0
}

phase_surface(){
  log "=== PHASE surface-sweep ($TARGET) ==="
  if [ "$DRY" = 1 ]; then log "   (dry-run: skipping network sweep)"; return 0; fi
  bash "$HA/surface-sweep.sh" "$TARGET" --slug "$SLUG" ${HOSTS_FILE:+--hosts "$HOSTS_FILE"} >>"$LOG" 2>&1
  local rc=$?
  if [ "$rc" = 3 ]; then
    # EDGE BLOCK (2026-11-18): the estate silently DROPs our packets, which looks like an outage.
    # Running the agent stages now would burn the whole pass against a black hole AND add to the
    # volume that caused the ban, so the pass ends here and block-watch.sh owns recovery detection.
    : > "$LOOPD/.blocked"
    log "   BLOCKED: estate unreachable (sweep rc=3) — skipping jsdeep + every agent stage this pass"
    if ! pgrep -f "block-watch.sh --slug $SLUG" >/dev/null 2>&1; then
      nohup bash "$HA/block-watch.sh" --slug "$SLUG" ${HOSTS_FILE:+--hosts "$HOSTS_FILE"} \
        --interval 900 --max-interval 3600 --notify >>"$LOG" 2>&1 &
      log "   block-watch.sh started (canary every 15m, backs off to 60m) — Discord on recovery"
    fi
    return 3
  fi
  [ "$rc" != 0 ] && log "   (sweep rc=$rc)"
  rm -f "$LOOPD/.blocked"
  log "=== PHASE jsdeep ($TARGET) ==="
  python3 "$HA/jsdeep.py" --target "$TARGET" --slug "$SLUG" >>"$LOG" 2>&1 || log "   (jsdeep non-zero)"
}

phase_recon(){
  log "=== PHASE recon (hermes) ==="
  local p; p="$(common_rules)
You are the RECON stage of a generic per-target loop. Working dir: $STATE.
Read: $SURF/* (ips, subdomains, httpx, headers, rootfiles, methods, dirs, urls, params, ports, js_urls)
and $LOOPD/jsdeep-leads.json (AST + source-map harvest).
Task: (1) list every NEW/changed host, endpoint, parameter, header anomaly, open port, fingerprint;
(2) for each, name the specific attack surface and the ONE most promising class;
(3) append one JSON line per lead to $LEADS {ts,asset,endpoint,class,hypothesis,next_test,status:\"open\"}.
Cap 20 leads, most promising first. No intrusive tests here.

$(routing_block)"
  printf '%s\n' "$p" > "$LOOPD/prompt-recon.txt"
  [ "$DRY" = 1 ] && { log "   (dry-run: prompt written)"; return 0; }
  run_stage recon "$LOOPD/prompt-recon.txt" 60 || log "   (recon non-zero)"
}

phase_hunt(){
  log "=== PHASE hunt (hermes) ==="
  local p; p="$(common_rules)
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
  run_stage hunt "$LOOPD/prompt-hunt.txt" 80 || log "   (hunt non-zero)"
}

phase_chain(){
  log "=== PHASE chain/bypass (opencode) ==="
  local p; p="$(common_rules)
You are the BYPASS/CHAINING stage. Read $CHAINS (candidates) and $LEADS.
For each candidate: (a) BYPASS the control — encoding, case, path shapes, parameter pollution,
alternate methods/headers, auth-context confusion; (b) CHAIN to real impact until it reaches a
qualifying class or you can state exactly why it cannot. Append to $CHAINS.
Do not mutate data. End with the ranked chains and each one's single missing step.

$(routing_block)"
  printf '%s\n' "$p" > "$LOOPD/prompt-chain.txt"
  [ "$DRY" = 1 ] && { log "   (dry-run: prompt written)"; return 0; }
  run_stage chain "$LOOPD/prompt-chain.txt" 60 || log "   (chain non-zero)"
}

phase_validate(){
  log "=== PHASE validate (opencode) ==="
  local p; p="$(common_rules)
You are the VALIDATION stage. Validate ONLY candidates claiming real impact. For each: reproduce
end-to-end from a clean shell; run the negative control and show it FAILING; rule out static echo,
caching and your own session; grade against the program grid; write
$LOOPD/validations/<id>.json {id,asset,endpoint,class,severity,program,cvss,evidence,control,repro,impact,confidence,read_only:true}.
If it cannot be reproduced with a passing control, mark it unproven — do NOT inflate.

$(routing_block)"
  printf '%s\n' "$p" > "$LOOPD/prompt-validate.txt"
  [ "$DRY" = 1 ] && { log "   (dry-run: prompt written)"; return 0; }
  run_stage validate "$LOOPD/prompt-validate.txt" 60 || log "   (validate non-zero)"

  # MECHANICAL GATE (2026-12-05): the same model used to hunt and grade its own records.
  # validate_gate.py refuses any validation JSON lacking required fields, an executed request
  # for xss/injection claims, or a stated negative control on high/critical severity.
  # A refused record is DOWNGRADED to a lead — it never reaches the notify gate as-is.
  if ls "$LOOPD"/validations/*.json >/dev/null 2>&1; then
    if ! python3 "$HA/validate_gate.py" "$LOOPD"/validations/*.json >>"$LOG" 2>&1; then
      log "   GATE: some validation records refused (missing evidence/control) — see log"
      for f in "$LOOPD"/validations/*.json; do
        python3 - "$f" <<'PY' >>"$LOG" 2>&1 || true
import json, sys, os
f = sys.argv[1]
try: d = json.load(open(f))
except Exception: raise SystemExit
problems = os.popen(f"python3 /root/hackbot-architecture/validate_gate.py {f}").read()
if "REFUSED" in problems:
    d["gate"] = "REFUSED_SELF_GRADE"
    json.dump(d, open(f, "w"), indent=1)
    print(f"   downgraded {os.path.basename(f)} -> lead (gate refusal)")
PY
      done
    else
      log "   GATE: all validation records carry minimum evidence"
    fi
  fi

  for f in "$LOOPD"/validations/*.json; do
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

IFS=',' read -ra WANT <<< "$PHASES"
log "=== $SLUG LOOP PASS START (target=$TARGET, phases=$PHASES) ==="
for ph in "${WANT[@]}"; do
  case "$ph" in
    recon|hunt|chain|validate)
      # Never run an agent stage while the estate is dropping our packets: the findings would be
      # fabricated by silence, and the traffic only deepens the ban.
      if [ -f "$LOOPD/.blocked" ]; then log "   skipping phase '$ph' — edge block in effect (recovery: block-watch.sh)"; continue; fi;;
  esac
  case "$ph" in
    coverage) phase_coverage;;
    surface)  phase_surface;;
    probes)   phase_probes;;
    recon)    phase_recon;;
    hunt)     phase_hunt;;
    chain)    phase_chain;;
    validate) phase_validate;;
    *) log "   unknown phase '$ph'";;
  esac
done
log "=== $SLUG LOOP PASS END ==="
# Surface the edge-block to the supervisor so it backs off instead of re-running the pass
# every 20m into a black hole.
[ -f "$LOOPD/.blocked" ] && exit 3
exit 0
