#!/bin/zsh
# For STITCH runs whose reproducing crashes are aborts without an ASan report (uncaught C++
# exceptions), replay a fixed sample with ASAN handle_abort=1 and record the first non-runtime
# frame:  abort_stacks.sh <cfg> <run_dir> [n=5]  -> <run_dir>/triage/abort_stacks.txt
S=${0:A:h:h}; cfg=$1 run=$2 n=${3:-5}
img=$(docker images --format '{{.Repository}}:{{.Tag}} {{.CreatedAt}}' | grep "^main_$cfg:" | sort -k2 -r | head -1 | cut -d' ' -f1)
awk -F"\t" 'NR>1 && $2!~/^0/ && ($3 ~ /rc=134/ || $3 == "") {print $1}' $run/triage/triage.tsv | head -$n > $run/triage/abort_sample.txt
docker run --rm --platform linux/amd64 --cpus=1 -v $S/proj/$cfg:/proj:ro -v $run/crashes:/crashes:ro -v $run/triage:/t $img bash -c '
  mkdir -p /build && cd /build && cp /proj/harnesses/harn1/harness.json . && cp /proj/config/info.json .
  stitchi inference to-schema --meta harness.json --output fuzzer.json >/dev/null 2>&1 && stitchi build full fuzzer >/dev/null 2>&1
  SYM=$(ls /usr/bin/llvm-symbolizer* | head -1); : > /t/abort_stacks.txt
  for f in $(cat /t/abort_sample.txt); do
    ASAN_OPTIONS=detect_leaks=0:handle_abort=1:symbolize=1:external_symbolizer_path=$SYM timeout 60 ./fuzzer -e /crashes/$f > /tmp/o 2>&1
    what=$(grep -m1 -A1 "terminate called" /tmp/o | tail -1 | sed "s/^ *//")
    fr=$(grep -E "^ +#[0-9]+ " /tmp/o | grep -vE "libc.so|libstdc|__asan|__sanitizer|abort|raise|pthread_kill|__cxa|terminate|__gnu_cxx|std::" | head -1 | sed -E "s/^ +#[0-9]+ 0x[0-9a-f]+ in //")
    shim=$(grep -oE "exec_shim_[0-9]+" /tmp/o | head -1)
    echo -e "$f\t$what\t$fr\t$shim" >> /t/abort_stacks.txt
  done'
cat $run/triage/abort_stacks.txt
