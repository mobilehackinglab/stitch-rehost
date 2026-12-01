#!/usr/bin/env python3
"""No-LLM spec adaptation: drop endpoints whose generated shim fails to compile.

usage: prune_spec.py <harness.json> <fuzzer.cpp> <build.log>
Maps each `fuzzer.cpp:LINE:COL: error:` to the enclosing `exec_shim_N`
(N == index into harness['endpoints']) and removes those endpoints.
Prints removed endpoint names; exit 1 if an error is outside any shim.
"""
import json, re, sys

harness_path, cpp_path, log_path = sys.argv[1:4]
h = json.load(open(harness_path))

shim_at = {}  # line -> shim index (start lines)
for i, line in enumerate(open(cpp_path), 1):
    m = re.match(r'extern "C" void exec_shim_(\d+)\(', line)
    if m:
        shim_at[i] = int(m.group(1))
starts = sorted(shim_at)

bad, outside = set(), []
for m in re.finditer(r'fuzzer\.cpp:(\d+):\d+: error: (.*)', open(log_path).read()):
    ln = int(m.group(1))
    owner = [s for s in starts if s <= ln]
    if not owner:
        outside.append(m.group(0)); continue
    bad.add(shim_at[owner[-1]])

for e in outside:
    print('OUTSIDE SHIM:', e)
removed = [h['endpoints'][i]['name'] for i in sorted(bad)]
for key in ('endpoints', 'endpoint_classifiers'):
    if key in h and len(h[key]) == len(h['endpoints']):
        h[key] = [x for i, x in enumerate(h[key]) if i not in bad]
json.dump(h, open(harness_path, 'w'), indent=2)
print('removed', len(removed), removed)
sys.exit(1 if outside else 0)
