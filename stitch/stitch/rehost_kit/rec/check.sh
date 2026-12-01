#!/bin/bash
# syntax-check every generated TU (and fixups.c, which gen.py also writes) with the STITCH base compiler;
# summary of error kinds
cd /g; rm -f fail.txt; n=0
for f in f_*.c $(ls fixups.c 2>/dev/null); do clang-17 -std=gnu17 -w -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types -fsyntax-only $f > /tmp/e 2>&1 || { n=$((n+1)); echo "$f" >> fail.txt; cat /tmp/e >> all_errors.txt; }; done
echo "files failing: $n / $(ls f_*.c fixups.c 2>/dev/null | wc -l)"
grep -oE "error: .*" all_errors.txt | sed -E "s/'[^']*'/X/g" | sort | uniq -c | sort -rn | head -30
