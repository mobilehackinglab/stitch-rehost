#!/bin/zsh
# Replay one STITCH crash graph with a symbolized ASan report (same build and options as triage_in_container.sh).
#   replay_stitch.sh <cfg> <graph file>
S=${0:A:h:h}; cfg=$1; g=${2:A}
img=${IMG:-$($S/scripts/img.sh $cfg asan)}   # IMG= skips the tag lookup (it re-runs docker build)
docker run --rm --platform linux/amd64 -v $S/proj/$cfg:/proj:ro -v ${g:h}:/crashes:ro $img bash -c "
  mkdir -p /build && cd /build && cp /proj/harnesses/harn1/harness.json /proj/config/info.json . &&
  stitchi inference to-schema --meta harness.json --output fuzzer.json >/dev/null 2>&1 &&
  stitchi build full fuzzer >/dev/null 2>&1 && echo \"built ./fuzzer from harnesses/harn1/harness.json (\$(grep -c 'exec_shim_[0-9]*(' fuzzer.cpp) shims)\" &&
  ASAN_OPTIONS=detect_leaks=0:symbolize=1:fast_unwind_on_malloc=0:malloc_context_size=12:external_symbolizer_path=\$(ls /usr/bin/llvm-symbolizer* | head -1) ./fuzzer -e /crashes/${g:t} 2>&1 | grep -v '^ *[0-9]* t:'"
