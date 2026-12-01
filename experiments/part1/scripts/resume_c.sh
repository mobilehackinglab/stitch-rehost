#!/bin/zsh
# Run the 3 STITCH libxml2_vuln campaigns one at a time, each only when >=15 GiB free
# and at most 3 libFuzzer containers still running; then re-run triage for everything.
S=${0:A:h:h}
free_gb() { df -g /System/Volumes/Data | awk 'NR==2{print $4}'; }
for r in 1 2 3; do
  until [ $(free_gb) -ge 15 ] && [ $(docker ps --format '{{.Image}}' | grep -c '^lf_') -le 3 ]; do sleep 60; done
  echo "$(date) start libxml2_vuln r$r free=$(free_gb)G" >> $S/logs/jobsC.log
  zsh $S/scripts/job.sh stitch libxml2_vuln $r 3600 >> $S/logs/jobsC.log 2>&1
done
until [ $(docker ps --format '{{.Image}}' | grep -c '^lf_') -eq 0 ]; do sleep 60; done
zsh $S/scripts/triage_all.sh >> $S/logs/triage_all.log 2>&1
echo "$(date) RESUME-C-DONE" >> $S/logs/jobsC.log
