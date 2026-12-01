#!/bin/zsh
# Serially triage every finished, untriaged run (re-run safely; skips done ones).
S=${0:A:h:h}
for d in $S/out/*/*/r[0-9]; do
  [ -f $d/triage/triage.tsv ] && continue
  cfg=$(basename $(dirname $(dirname $d))); kind=$(basename $(dirname $d))
  if [ $kind = stitch ]; then
    tail -1 $d/stitch_cli.log 2>/dev/null >/dev/null; [ -f $d/fuzzer.log ] || continue
    pgrep -f "out/$cfg/stitch/$(basename $d) " >/dev/null && continue    # still fuzzing
    grep -q "done stitch $cfg $(basename $d) " $S/logs/jobs*.log || continue
    $S/scripts/triage.sh stitch $cfg $d > /dev/null 2>&1
  else
    h=${kind#lf_}; grep -q "done lf $cfg $h $(basename $d)\$" $S/logs/jobs*.log || continue
    $S/scripts/triage.sh lf $cfg $h $d > /dev/null 2>&1
  fi
  echo "$(date '+%T') triaged $cfg/$kind/$(basename $d): $(awk -F'\t' 'NR>1{t++; if($2!~/^0\//)r++} END{print t" crashes, "r+0" reproducible"}' $d/triage/triage.tsv)"
done
