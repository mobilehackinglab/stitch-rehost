#!/usr/bin/env python3
"""Label every crash bucket (blog/data/buckets.json) as a real library bug or a false positive.

Rules are explicit and checked in order; each was validated on example logs (see the blog's
"How we triaged" section). Writes blog/data/labels.json and prints a summary per config/fuzzer.

  real     a defect in the library: the crash and (for UAF) the free are inside library code,
           on inputs that respect the API contract
  harness  the harness broke the API contract (freed an object it still uses, passed NULL where
           the API forbids it, passed a different object as a parser context, called an internal
           parser callback outside a parse)
  oracle   an LLM-written FUZZ_ASSERT that fails on correct library behaviour
  review   inconclusive without maintainer-level analysis; not counted as real
"""
import collections, json, os, re

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = json.load(open(os.path.join(W, 'blog', 'data', 'buckets.json')))
names = {}
for cfg in {b['cfg'] for b in B}:
    p = os.path.join(W, 'proj', cfg, 'harnesses', 'harn1', 'harness.json')
    if os.path.exists(p):
        names[cfg] = [e['name'] for e in json.load(open(p))['endpoints']]

# libxml2 functions documented as internal ("DEPRECATED: Internal function, don't use") or SAX2
# callbacks that require an in-progress parse (ctxt->input / ctxt->node set up by the parser)
INTERNAL_XML = re.compile(r'^(xmlParse(?!Doc$|File$|Memory$|InNodeContext$|Chunk$|Balanced)|xmlSAX2|xmlSkipBlankChars|'
                          r'xmlParserHandle|xmlCurrentChar|xmlCopyChar|xmlStringCurrentChar|htmlParse(?!Doc$|File$|Chunk$))')


def label(b):
    cfg, fz, kind, site, free, alloc = b['cfg'], b['fuzzer'], b['kind'], b['site'], b['free'], b.get('alloc', '')
    last = [names.get(cfg, [])[e] for e in b.get('last_eps', []) if e < len(names.get(cfg, []))]
    if kind.startswith('FUZZ_ASSERT'):
        return 'oracle', 'LLM-written FUZZ_ASSERT fails on correct behaviour (stale typestate after an error was recorded)'
    if site.startswith('HARNESS:') and kind in ('attempting', 'heap-use-after-free', 'double-free', 'bad-free'):
        return 'harness', f'invalid or double free inside the harness ({site[8:]})'
    if kind == 'attempting' and fz == 'stitch':
        return 'harness' if free.startswith('HARNESS:') or not free else 'review', 'double free across endpoints'
    if free.startswith('HARNESS:'):
        return 'harness', f'object freed by the harness ({free[8:]}) and used again'
    if 'lottie_animation_from_data' in (site + b.get('example', '')) or (fz == 'stitch' and cfg.startswith('rlottie') and kind.startswith('uncaught std::logic_error')):
        return 'harness', 'NULL resource_path passed to lottie_animation_from_data (C API builds std::string from it)'
    if alloc and re.match(r'(xmlGetThreadLocalStorage|xmlStrdup@src/xmlstring.c:54)', alloc) and 'Ctxt' in site + kind + str(last) + alloc or \
       (alloc.startswith('xmlGetThreadLocalStorage') and fz == 'stitch'):
        return 'harness', f'a different object passed as parser context (allocated in {alloc.split("@")[0]})'
    if site.startswith('xmlCtxtResetLastError') and fz == 'stitch':
        return 'harness', 'a string passed as parser context'
    if fz == 'stitch' and kind.startswith('stack-use-after'):
        return 'harness', 'input built on a shim stack frame and read after the shim returned'
    if fz == 'stitch' and kind == 'signal/abort' and cfg.startswith('libxml2') and last and all(INTERNAL_XML.match(n) for n in last[:1]):
        return 'harness', 'internal parser / SAX2 callback called outside a parse (NULL parser state)'
    if fz == 'stitch' and kind == 'signal/abort' and cfg.startswith('libxml2'):
        return 'review', 'SEGV without sanitizer report; last call ' + (last[0] if last else '?')
    if site.startswith('xmlOutputBufferClose') and free.startswith('xmlOutputBufferClose'):
        return 'harness', 'output buffer closed twice by the harness'
    if fz == 'stitch' and cfg.startswith('libxml2') and site.startswith(('htmlParseHTMLName', 'xmlParseXMLDecl', 'xmlValidGetPotentialChildren')):
        return 'review', 'internal parser function called directly on a harness-built input; plausible misuse'
    # ground truth / real defects
    if cfg == 'jsoncpp_vuln' and 'getLocationLineAndColumn' in site and 'Json::Reader::parse' in free:
        return 'real', 'jsoncpp #1623: Reader::parse frees the document the error locations point into'
    if cfg == 'jsoncpp_vuln' and site.startswith('Json::Value::CZString::CZString'):
        return 'review', 'use-after-free in Value::copy; needs reduction'
    if cfg == 'libxml2_vuln' and 'malloc failure erroneously reported' in kind:
        return 'real', 'libxml2 2.13.5 reports a malloc failure that did not happen (caught by the upstream fuzz harness check; not reproduced on 2.15 with the same harness and time)'
    if cfg == 'libxml2_vuln' and site.startswith('xmlPushInput'):
        return 'real', 'libxml2 2.13.5 NULL dereference in xmlPushInput (not reproduced on 2.15)'
    if cfg == 'rlottie_vuln' and fz == 'libFuzzer':
        if 'parseKeyFrame' in site:
            return 'real', 'rlottie v0.2: empty-keyframe NULL dereference'
        if 'parseObjectTypeAttr' in site or 'toColor' in site:
            return 'real', 'rlottie v0.2: NULL string from the JSON parser passed to strcmp/strlen'
        if kind.startswith('uncaught std::logic_error'):
            return 'real', 'rlottie v0.2: NULL string from the JSON parser used to build std::string'
    if fz == 'stitch' and kind.startswith('heap-use-after-free') and 'getLocationLineAndColumn' in site:
        return 'harness', 'document freed by the harness before the error query'
    return 'review', 'not yet classified'


out = []
for b in B:
    cls, why = label(b)
    out.append({**b, 'label': cls, 'why': why})
json.dump(out, open(os.path.join(W, 'blog', 'data', 'labels.json'), 'w'), indent=1)
summary = collections.defaultdict(collections.Counter)
for x in out:
    summary[(x['cfg'], x['fuzzer'])][x['label']] += x['n']
for k in sorted(summary):
    print(f'{k[0]:16} {k[1]:9} ' + '  '.join(f'{c}={n}' for c, n in sorted(summary[k].items())))
print('\nreal buckets:')
for x in out:
    if x['label'] == 'real':
        print(f"  {x['cfg']:14} {x['fuzzer']:9} n={x['n']:4} {x['why']}")
print('\nreview buckets:')
for x in out:
    if x['label'] == 'review':
        print(f"  {x['cfg']:14} {x['fuzzer']:9} n={x['n']:4} {x['site'][:50]} {x['why']}")
