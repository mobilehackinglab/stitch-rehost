#!/bin/zsh
# After the 21:27 Docker crash: libxml2_vuln STITCH triage and coverage strictly one at a time
# (each loads a 2.2 GB spec), then the lf coverage runs the crash interrupted.
S=${0:A:h:h}
for r in 1 2; do
  d=$S/out/libxml2_vuln/stitch/r$r
  $S/scripts/triage.sh stitch libxml2_vuln $d > $S/logs/triage_lxv_r$r.log 2>&1
  echo "$(date '+%T') triaged libxml2_vuln/stitch/r$r: $(awk -F'\t' 'NR>1{t++; if($2!~/^0\//)r++} END{print t" crashes, "r+0" reproducible"}' $d/triage/triage.tsv)" >> $S/logs/triage_all.log
done
for r in 1 2; do
  d=$S/out/libxml2_vuln/stitch/r$r
  zsh $S/scripts/cov.sh stitch libxml2_vuln $d > $d/cov.log 2>&1
  echo "$(date '+%T') cov libxml2_vuln/stitch/r$r: $(tail -1 $d/cov.log)" >> $S/logs/cov_all.log
done
for c in rlottie_latest rlottie_vuln; do
  d=$S/out/$c/lf_rlottie_render/r2
  [ -f $d/cov/summary.json ] || { zsh $S/scripts/cov.sh lf $c rlottie_render $d > $d/cov.log 2>&1; echo "$(date '+%T') cov $c/lf_rlottie_render/r2: $(tail -1 $d/cov.log)" >> $S/logs/cov_all.log; }
done
echo "$(date '+%T') CHAIN-LXV-DONE" >> $S/logs/cov_all.log
