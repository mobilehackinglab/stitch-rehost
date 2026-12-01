#!/bin/zsh
# prune_loop.sh <cfg> : iteratively drop non-compiling endpoints from proj/<cfg>/harnesses/harn1
S=${0:A:h:h}; cfg=$1; P=$S/proj/$cfg; W=$S/logs/prune_$cfg; mkdir -p $W
img=$($S/scripts/img.sh $cfg asan)
for it in 1 2 3 4 5 6 7 8; do
  docker run --rm --platform linux/amd64 -v $P:/proj:ro -v $W:/w $img bash -c 'mkdir /b && cd /b && cp /proj/harnesses/harn1/harness.json /proj/config/info.json . && stitchi inference to-schema --meta harness.json --output fuzzer.json >/dev/null 2>&1 && stitchi build full fuzzer > /w/build.log 2>&1; rc=$?; cp fuzzer.cpp /w/ 2>/dev/null; chmod a+rw /w/*; exit $rc'
  rc=$?; echo "iter $it build rc=$rc"
  [ $rc = 0 ] && { echo "BUILD OK"; break; }
  python3 -I $S/scripts/prune_spec.py $P/harnesses/harn1/harness.json $W/fuzzer.cpp $W/build.log | tee -a $W/removed.txt || { echo "STOP: error outside shims"; grep ' error:' $W/build.log | head; break; }
done
