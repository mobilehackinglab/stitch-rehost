#!/bin/bash
# Replays every crash N times with ASan, one TSV row per crash. No LLM involved.
#   MODE=stitch: build ./fuzzer from /proj spec, replay /crashes/graph_* with `-e`
#   MODE=lf:     replay /crashes/crash-* with libFuzzer binary $BIN
# Columns: crash repro kind crash_frames free_frames shim
N=${N:-3}
OUT=${OUT:-/out}   # results dir (lf images keep their binaries in /out/asan, so lf mounts results at /tout)
if [ "$MODE" = stitch ]; then
  mkdir -p /build && cd /build && cp /proj/harnesses/${HARN:-harn1}/harness.json . && cp /proj/config/info.json .
  stitchi inference to-schema --meta harness.json --output fuzzer.json >/dev/null 2>&1 &&
  stitchi build full fuzzer >/build/build.log 2>&1 || { echo "BUILD FAILED"; tail -20 /build/build.log; exit 1; }
  RUN() { ./fuzzer -e "$1"; }
  GLOB='/crashes/graph_*'
else
  cd /tmp
  RUN() { $BIN -runs=1 "$1"; }
  GLOB='/crashes/crash-* /crashes/oom-* /crashes/timeout-*'
fi
SYM=$(ls /usr/bin/llvm-symbolizer* 2>/dev/null | head -1)
export ASAN_OPTIONS=detect_leaks=0:handle_abort=1:symbolize=1:fast_unwind_on_malloc=0:malloc_context_size=30:allocator_may_return_null=1:hard_rss_limit_mb=${RSS:-2048}:external_symbolizer_path=$SYM
# frames that belong to the sanitizer runtime, libc or the fuzzing engine (not the target)
NOISE='libclang_rt|asan_|__sanitizer|__interceptor|libc\.so|libc-start|libc_start|csu/|stitch_core|libafl|LLVMFuzzer|fuzzer::|operator new|operator delete|malloc|free|realloc|calloc|_start|main \(| main /'
frames() { grep -E '^ +#[0-9]+ 0x' | grep -vE "$NOISE" | head -${2:-3} | sed -E 's/^ +#[0-9]+ 0x[0-9a-f]+ in //; s/\(.*\) //; s/ \/(fuzz\/src|src\/b|build|tmp\/x)\// /' | awk '{print $1"@"$NF}' | tr '\n' ';'; }
echo -e "crash\trepro\tkind\tcrash_frames\tfree_frames\tshim" > $OUT/triage.tsv
# at most MAX crash files per run, fixed-seed sample (same rule for both fuzzers)
ls -1 $GLOB 2>/dev/null | sort > /tmp/all_crashes
echo "total_crash_files=$(wc -l < /tmp/all_crashes) max=${MAX:-300}" > $OUT/sample.txt
shuf -n ${MAX:-300} --random-source=<(yes 42) /tmp/all_crashes | sort > /tmp/sample
for f in $(cat /tmp/sample); do
  [ -f "$f" ] || continue
  n=0; kind=""; cf=""; ff=""; shim=""
  for i in $(seq $N); do
    # one replay first; only crashing inputs get the remaining confirmations
    [ $i -eq 2 ] && [ $n -eq 0 ] && break
    timeout 60 bash -c "$(declare -f RUN); RUN '$f'" > /tmp/o 2>&1; rc=$?
    if grep -qE 'ERROR: (Address|Undefined|Leak)Sanitizer|SUMMARY: |runtime error:|==ERROR: libFuzzer' /tmp/o || [ $rc -eq 124 ] || [ $rc -ge 128 ]; then
      n=$((n+1))
      if [ -z "$kind" ]; then
        kind=$(grep -m1 -oE 'AddressSanitizer: [a-zA-Z-]+|libFuzzer: [a-z-]+|runtime error: [^:]+' /tmp/o)
        [ $rc -eq 124 ] && kind="hang(>60s)"
        [ -z "$kind" ] && kind="rc=$rc"
        cf=$(sed -n '/ERROR: AddressSanitizer\|ERROR: libFuzzer/,/^$/p' /tmp/o | frames x 3)
        ff=$(sed -n '/^freed by thread/,/^$/p' /tmp/o | frames x 3)
        shim=$(grep -m1 -oE 'exec_shim_[0-9]+' /tmp/o)
        cp /tmp/o $OUT/$(basename $f).log
      fi
    fi
  done
  echo -e "$(basename $f)\t$n/$N\t$kind\t$cf\t$ff\t$shim" >> $OUT/triage.tsv
done
chmod -R a+rwX $OUT
