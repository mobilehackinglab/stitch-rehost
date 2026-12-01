#!/bin/zsh
# Keep triaging + measuring coverage as runs finish, until everything is done.
S=${0:A:h:h}
while true; do
  zsh $S/scripts/triage_all.sh >> $S/logs/triage_all.log 2>&1
  zsh $S/scripts/cov_all.sh >> $S/logs/cov_all.log 2>&1
  [ $(pgrep -f scripts/job.sh | wc -l) -eq 0 ] && ! pgrep -f 'queue_b.sh|requeue_lx' >/dev/null && break
  sleep 300
done
zsh $S/scripts/triage_all.sh >> $S/logs/triage_all.log 2>&1; zsh $S/scripts/cov_all.sh >> $S/logs/cov_all.log 2>&1
echo "$(date) POST-DONE" >> $S/logs/cov_all.log
