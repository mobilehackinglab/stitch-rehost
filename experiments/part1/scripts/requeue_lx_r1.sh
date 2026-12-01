#!/bin/zsh
W=${0:A:h:h}
until [ $(pgrep -f "scripts/job.sh" | wc -l) -lt 12 ]; do sleep 30; done
zsh $W/scripts/job.sh stitch libxml2_vuln 1 3600 >> $W/logs/jobsB.log 2>&1
