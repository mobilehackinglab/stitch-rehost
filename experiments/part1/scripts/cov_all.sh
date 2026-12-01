#!/bin/zsh
# Coverage for every finished run that has none yet (serial; safe to re-run).
S=${0:A:h:h}
for d in $S/out/*/*/r[0-9]; do
  [ -f $d/cov/summary.json ] && continue
  cfg=$(basename $(dirname $(dirname $d))); kind=$(basename $(dirname $d)); r=$(basename $d)
  [[ $cfg == _* ]] && continue
  if [ $kind = stitch ]; then
    grep -q "done stitch $cfg $r " $S/logs/jobs*.log || continue
    pgrep -f "out/$cfg/stitch/$r " >/dev/null && continue
    zsh $S/scripts/cov.sh stitch $cfg $d > $d/cov.log 2>&1
  else
    h=${kind#lf_}; grep -q "done lf $cfg $h $r\$" $S/logs/jobs*.log || continue
    zsh $S/scripts/cov.sh lf $cfg $h $d > $d/cov.log 2>&1
  fi
  echo "$(date '+%T') cov $cfg/$kind/$r: $(tail -1 $d/cov.log)"
done
