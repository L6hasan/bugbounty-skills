#!/usr/bin/env bash
# leclerc-supervisor.sh — endless hunt-loop for Leclerc Drive (Infomil), mirroring the ISOS
# principal-supervisor pattern: one hunt-loop pass, then a rest, forever.
# Re-launched pass inherits the existing register/coverage at /root/state/recon/leclercdrive.
SLUG=leclercdrive
STATE=/root/state/recon/leclercdrive
LOCK=/root/state/targets/running/leclercdrive.meta
LOG=$STATE/leclerc-supervisor.log

if [ -f /root/state/targets/running/$SLUG.lock ] && kill -0 "$(cat /root/state/targets/running/$SLUG.lock 2>/dev/null)" 2>/dev/null; then
  echo "$(date -u +'%F %T') another leclerc-supervisor is live — exiting" >> "$LOG"; exit 0
fi
echo $$ > /root/state/targets/running/$SLUG.lock

pass=1
while true; do
  echo "$(date -u +'%F %T') ══ leclercdrive PASS $pass START ══" >> "$LOG"
  bash /root/hackbot-architecture/hunt-loop.sh \
    --target www.leclercdrive.fr --slug "$SLUG" \
    --scope /root/scope/leclercdrive-in-scope.txt \
    --hosts /root/scope/leclercdrive-hosts.txt \
    --exclusions /root/scope/leclercdrive-excluded-noise.txt \
    --phases coverage,surface,recon,hunt,chain,validate \
    >> "$LOG" 2>&1
  rc=$?
  echo "$(date -u +'%F %T') ══ leclercdrive PASS $pass END rc=$rc — sleeping 1800s ══" >> "$LOG"
  pass=$((pass+1))
  sleep 1800
done
