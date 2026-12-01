#!/bin/zsh
# One fuzzing campaign, pinned to 1 CPU.
#   job.sh stitch <cfg> <rep> <secs>
#   job.sh lf <cfg> <harness> <rep> <secs>
S=${0:A:h:h}
kind=$1
if [ $kind = stitch ]; then
  cfg=$2 rep=$3 secs=$4
  out=$S/out/$cfg/stitch/r$rep; rm -rf $out; mkdir -p $out
  cd $S/proj/$cfg
  date +%s > $out/start_epoch
  # libxml2_vuln's 1483-endpoint schema alone is ~2.1 GB in the fuzzer process, so it gets 8 GB (4 GB was exceeded at 4.1 GB)
  rss=2048; [ $cfg = libxml2_vuln ] && rss=8192
  STITCH_DOCKER_EXTRA="--cpus=1" $S/venv/bin/stitch fuzz --name harn1 --no-triage --hard-rss-limit-mb $rss \
    -o $out --time-limit-seconds $secs > $out/stitch_cli.log 2>&1
  rc=$?; echo "$(date) done stitch $cfg r$rep rc=$rc"
else
  cfg=$2 h=$3 rep=$4 secs=$5
  out=$S/out/$cfg/lf_$h/r$rep; rm -rf $out; mkdir -p $out/corpus $out/crashes
  dict=""; docker run --rm --platform linux/amd64 lf_$cfg test -f /out/dict/$h.dict && dict="-dict=/out/dict/$h.dict"
  date +%s > $out/start_epoch
  docker run --rm --cpus=1 --platform linux/amd64 -v $out:/o -e ASAN_OPTIONS=detect_leaks=0 lf_$cfg \
    bash -c "cd /o && /out/asan/$h -fork=1 -ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1 \
      -max_total_time=$secs -rss_limit_mb=2048 -timeout=10 -detect_leaks=0 $dict \
      -artifact_prefix=/o/crashes/ /o/corpus > /o/lf.log 2>&1; chmod -R a+rwX /o"
  echo "$(date) done lf $cfg $h r$rep"
fi
