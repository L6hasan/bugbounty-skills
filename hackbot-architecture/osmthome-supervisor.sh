#!/usr/bin/env bash
# osmthome-supervisor.sh — endless hunt-loop for OSM Thome (eCrew + IHM UAT), isolated from leclerc.
SLUG=osmthome
STATE=/root/state/recon/osmthome
LOG=$STATE/osmthome-supervisor.log
mkdir -p "$STATE" /root/state/targets/running

if [ -f /root/state/targets/running/$SLUG.lock ] && kill -0 "$(cat /root/state/targets/running/$SLUG.lock 2>/dev/null)" 2>/dev/null; then
  echo "$(date -u +'%F %T') another osmthome-supervisor is live — exiting" >> "$LOG"; exit 0
fi
echo $$ > /root/state/targets/running/$SLUG.lock

pass=1
while true; do
  echo "$(date -u +'%F %T') ══ osmthome PASS $pass START ===" >> "$LOG"
  bash /root/hackbot-architecture/hunt-loop.sh \
    --target ihm-uat.osmthome.com --slug "$SLUG" \
    --scope /root/scope/osmthome-in-scope.txt \
    --hosts /root/scope/osmthome-hosts.txt \
    --exclusions /root/scope/osmthome-excluded-noise.txt \
    --phases coverage,surface,probes,recon,auth,hunt,chain,l6,validate,report,l10 \
    >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" -eq 2 ]; then printf '[%s] CYCLE FAILED rc=2 — required stage failed\n' "$(date '+%F %T')" >&2; fi
  if [ "${HUNT_SUPERVISOR_ONCE:-0}" = "1" ]; then exit "$rc"; fi
  echo "$(date -u +'%F %T') ══ osmthome PASS $pass END rc=$rc — sleeping 1800s ══" >> "$LOG"
  pass=$((pass+1))
  sleep 1800
done
