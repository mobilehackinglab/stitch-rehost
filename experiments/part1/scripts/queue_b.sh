#!/bin/zsh
# After each remaining inference: build-check (no-LLM prune if needed), then 3 STITCH campaigns.
W=${0:A:h:h}
run_cfg() { # cfg stagger_secs
  c=$1; until grep -q '^exit ' $W/logs/${c}_infer.log 2>/dev/null; do sleep 60; done
  grep -q '^exit 0' $W/logs/${c}_infer.log || { echo "$(date) $c INFER FAILED" >> $W/logs/jobsB.log; return; }
  cp $W/proj/$c/harnesses/harn1/harness.json $W/proj/$c/harnesses/harn1_inferred_orig.json
  zsh $W/scripts/prune_loop.sh $c > $W/logs/prune_$c.out 2>&1
  grep -q 'BUILD OK' $W/logs/prune_$c.out || { echo "$(date) $c BUILD FAILED" >> $W/logs/jobsB.log; return; }
  echo "$(date) $c spec ready: $(grep -c '^removed' $W/logs/prune_$c.out) prune iterations" >> $W/logs/jobsB.log
  for r in 1 2 3; do until [ $(pgrep -f "scripts/job.sh" | wc -l) -lt 12 ]; do sleep 30; done; zsh $W/scripts/job.sh stitch $c $r 3600 >> $W/logs/jobsB.log 2>&1 & sleep $2; done
  wait
}
run_cfg rlottie_latest 60 &
run_cfg rlottie_vuln 60 &
run_cfg libxml2_vuln 900 &
wait
echo "$(date) QUEUE-B-DONE" >> $W/logs/jobsB.log
