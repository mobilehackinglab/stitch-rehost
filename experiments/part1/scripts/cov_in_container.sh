#!/bin/bash
# Identical coverage procedure for both fuzzers (runs in the target's coverage image).
#   MODE=stitch: build ./fuzzer from /proj spec, replay /run/queue/* with `-e`
#   MODE=lf:     replay /run/corpus/* with the libFuzzer coverage binary BIN
# Writes /run/cov/{merged.profdata,cov.lcov,summary.json}
set -u
mkdir -p /run/cov /tmp/prof && rm -f /tmp/prof/*
export ASAN_OPTIONS=detect_leaks=0
if [ "$MODE" = stitch ]; then
  mkdir -p /b && cd /b && cp /proj/harnesses/harn1/harness.json /proj/config/info.json .
  stitchi inference to-schema --meta harness.json --output fuzzer.json >/dev/null 2>&1
  stitchi build full fuzzer > /run/cov/build.log 2>&1 || { echo BUILD FAILED; exit 1; }
  BIN=/b/fuzzer
  ./fuzzer --bypass-validation >/dev/null 2>&1   # create pspec cache (as run_cover.py does)
  for q in /run/queue/*; do
    [ -f "$q" ] || continue
    LLVM_PROFILE_FILE=/tmp/prof/$(basename $q).profraw timeout 15 ./fuzzer -e "$q" --bypass-validation >/dev/null 2>&1
  done
  SRC_RE='^/fuzz/src/'
else
  cd /tmp
  # whole corpus in one process (fork-mode crashes live in crashes/, not the corpus);
  # fall back to one process per input if that run produced no profile
  LLVM_PROFILE_FILE=/tmp/prof/all.profraw timeout 3600 $BIN -runs=0 -timeout=15 /run/corpus >/dev/null 2>&1
  if [ ! -s /tmp/prof/all.profraw ]; then
    rm -f /tmp/prof/*
    for q in /run/corpus/*; do
      [ -f "$q" ] || continue
      LLVM_PROFILE_FILE=/tmp/prof/$(basename $q).profraw timeout 15 $BIN "$q" >/dev/null 2>&1
    done
  fi
  SRC_RE='^/src/b/'
fi
ls /tmp/prof/*.profraw > /tmp/list 2>/dev/null
llvm-profdata-17 merge -sparse -f /tmp/list -o /run/cov/merged.profdata
llvm-cov-17 export $BIN -instr-profile=/run/cov/merged.profdata -format=lcov > /tmp/all.lcov
# Keep only library sources (same relative filter for both), rewrite to relative paths
python3 - "$SRC_RE" "$TARGET" <<'EOF'
import re,sys,json
src_re,target=sys.argv[1],sys.argv[2]
LIB={'jsoncpp':r'^(src/lib_json/|include/)',
     'libxml2':r'^([^/]+\.c$|include/)',
     'rlottie':r'^(src/|inc/)',
     'quram':r'^f_[^/]+\.c$'}[target]   # rehosted Quram: one generated file per function
EXCL=r'(^|/)(test|tests|fuzz|example|examples|build)/'
out=[];keep=False;files=0;lf=lh=0;fn=fh=0;cur=None
for line in open('/tmp/all.lcov'):
    if line.startswith('SF:'):
        p=line[3:].strip()
        m=re.match(src_re,p)
        rel=p[m.end():] if m else None
        keep=bool(rel and re.match(LIB,rel) and not re.search(EXCL,rel))
        if keep: files+=1; out.append('SF:'+rel+'\n')
        continue
    if not keep: continue
    if line.startswith('DA:'):
        n,c=line[3:].split(',')[:2]; lf+=1; lh+= int(c)>0
    elif line.startswith('FNDA:'):
        fn+=1; fh+= int(line[5:].split(',')[0])>0
    out.append(line)
open('/run/cov/cov.lcov','w').writelines(out)
json.dump({'files':files,'lines_instrumented':lf,'lines_covered':lh,'functions_covered':fh,'functions_seen':fn},open('/run/cov/summary.json','w'))
print(json.dumps({'files':files,'lines_covered':lh,'lines_instrumented':lf,'functions_covered':fh}))
EOF
chmod -R a+rwX /run/cov
