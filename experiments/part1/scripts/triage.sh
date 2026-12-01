#!/bin/zsh
# Replay+classify all crashes of one run (writes <run>/triage/triage.tsv).
#   triage.sh stitch <cfg> <run_dir>
#   triage.sh lf <cfg> <harness> <run_dir>
S=${0:A:h:h}
if [ $1 = stitch ]; then
  cfg=$2 run=$3; img=$($S/scripts/img.sh $cfg asan)
  args=(-v $S/proj/$cfg:/proj:ro -e MODE=stitch)
  # libxml2_vuln's 1483-endpoint schema needs >4 GB in the fuzzer process (as when fuzzing)
  [ $cfg = libxml2_vuln ] && args+=(-e RSS=8192)
else
  cfg=$2 h=$3 run=$4; img=lf_$cfg
  args=(-e MODE=lf -e BIN=/out/asan/$h)
fi
mkdir -p $run/triage
docker run --rm --platform linux/amd64 --cpus=1 $args -v $run/crashes:/crashes:ro -v $run/triage:/tout -e OUT=/tout \
  -v $S/scripts/triage_in_container.sh:/t.sh:ro -e N=${N:-3} $img bash /t.sh
