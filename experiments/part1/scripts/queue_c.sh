#!/bin/zsh
# libxml2_vuln STITCH reps 1-2 with an 8 GB RSS limit, staggered 900 s (to-schema peaks at startup).
S=${0:A:h:h}
zsh $S/scripts/job.sh stitch libxml2_vuln 1 3600 >> $S/logs/jobsC.log 2>&1 &
sleep 900
zsh $S/scripts/job.sh stitch libxml2_vuln 2 3600 >> $S/logs/jobsC.log 2>&1 &
wait
echo "$(date) QUEUE-C-DONE" >> $S/logs/jobsC.log
