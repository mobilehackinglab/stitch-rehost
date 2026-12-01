"""stitch rehost — rebuild a closed-source (binary-only) library as C that STITCH can instrument,
and prove the rebuild behaves like the original before fuzzing it.

    stitch rehost init       <dir> --lib X.so --entries a,b [--stop c,d] [--device SERIAL]
    stitch rehost decompile  <dir>            Ghidra headless: libc signatures, parameter ID, export
    stitch rehost generate   <dir>            call-graph closure + one C file per function + data image
    stitch rehost llm        <dir> --mode repair|port|retval [-m MODEL] [--budget USD] [fn ...]
    stitch rehost verify     <dir>            swap-in screen on arm64: every function vs the original
                                              (--standalone: also the rebuilt library alone on arm64)
    stitch rehost improve    <dir> [--budget USD] [--rounds N]   verify-gated LLM fix loop
    stitch rehost package    <dir> --project P   STITCH project (local_path) -> stitch infer/test/fuzz
    stitch rehost status     <dir>

The project directory holds rehost.json and a rec/ tree (copied from the bundled kit by init).
LLM stages use STITCH's model settings (-m / project model / default) and OPENAI_API_KEY /
OPENAI_BASE_URL, with an on-disk cache and a cost ledger in rec/llm_cache/.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

from .._colors import ok, err, fatal

KIT = Path(__file__).resolve().parent.parent / "rehost_kit"
NDK = Path(os.environ.get("ANDROID_NDK_HOME", Path.home() / "Library/Android/sdk/ndk/29.0.14206865"))
NDKBIN = next((NDK / "toolchains/llvm/prebuilt").glob("*/bin"), NDK / "toolchains/llvm/prebuilt/linux-x86_64/bin")
GHIDRA = Path(os.environ.get("GHIDRA_HOME", Path.home() / "Research/ghidra_11.4.2_PUBLIC"))


def _proj(args) -> tuple[Path, dict]:
    d = Path(args.dir).resolve()
    cfg = d / "rehost.json"
    if not cfg.exists():
        fatal(f"{cfg} not found — run `stitch rehost init` first")
    return d, json.loads(cfg.read_text())


def _run(cmd, cwd, env=None) -> int:
    print("+ " + " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run([str(c) for c in cmd], cwd=cwd, env={**os.environ, **(env or {})}).returncode


def _llm_env(args, cfg) -> dict:
    from .._project import DEFAULT_MODEL
    if "OPENAI_API_KEY" not in os.environ:
        fatal("OPENAI_API_KEY is not set (OPENAI_BASE_URL selects an OpenAI-compatible endpoint)")
    return {"REHOST_MODEL": getattr(args, "model", None) or cfg.get("model") or DEFAULT_MODEL}


def do_init(args):
    d = Path(args.dir).resolve()
    (d / "bin").mkdir(parents=True, exist_ok=True)
    lib = Path(args.lib).resolve()
    shutil.copy(lib, d / "bin" / lib.name)
    for sub in ("rec", "ghidra_scripts", "fidelity"):
        src, dst = KIT / sub, d / sub
        if dst.exists() and not args.force:
            continue
        shutil.copytree(src, dst, dirs_exist_ok=True)
    cfg = {
        "lib": f"bin/{lib.name}",
        "export": "export",
        "image_base": "0x100000",
        "entries": args.entries.split(","),
        "stop": args.stop.split(",") if args.stop else [],
        "objdump": str(NDKBIN / "llvm-objdump"),
        "cc_container": "rehost_cc",
        "device": args.device,
        "flatten_cxx": True,
        "model": args.model,
    }
    (d / "rehost.json").write_text(json.dumps(cfg, indent=2))
    if cfg["flatten_cxx"]:
        # Android C++ layer: NDK/bionic/libc++ declarations for every TU, the host runtime that
        # implements them, and source overrides for the AArch64 outline-atomics helpers
        android = KIT / "rec" / "android"
        shutil.copy(android / "android_decls.h", d / "rec")
        shutil.copy(android / "android_rt.c", d / "rec" / "runtime")
        shutil.copy(android / "android_icu.c", d / "rec" / "runtime")
        if _is_extractor_plugin(d / cfg["lib"]):
            # plugin ABI header + flat driver API (xtr_*) a STITCH harness calls
            for f in EXTRACTOR_RT:
                shutil.copy(android / f, d / "rec" / "runtime")
        (d / "rec" / "override").mkdir(exist_ok=True)
        for f in (android / "override").glob("*.c"):
            shutil.copy(f, d / "rec" / "override")
        md = d / "rec" / "manual_decls.h"
        if '#include "android_decls.h"' not in md.read_text():
            md.write_text(md.read_text() + '#include "android_decls.h"\n')
    ok(f"rehost project at {d} ({lib.name}, entries {', '.join(cfg['entries'])})")



EXTRACTOR_RT = ("media_extractor_plugin.h", "extractor_api.h", "extractor_api.c")


def _is_extractor_plugin(lib) -> bool:
    """an Android media extractor plugin exports GETEXTRACTORDEF (MediaExtractorPluginApi)"""
    out = subprocess.run([str(NDKBIN / "llvm-readelf"), "--dyn-syms", "-W", str(lib)], capture_output=True, text=True).stdout
    return any(l.split()[-1].split("@")[0] == "GETEXTRACTORDEF" for l in out.splitlines() if l.split())


def do_sync(args):
    """init copies the kit into the project; bring those copies up to date with the installed kit.
    Project-specific files (rec/override, manual_decls.h, skip lists, runtime extras) are left alone."""
    d, cfg = _proj(args)
    pairs = [(f, d / "rec" / f.name) for f in sorted((KIT / "rec").iterdir())
             if f.is_file() and (f.suffix == ".py" or f.name in ("ghidra_prelude.h", "check.sh"))]
    pairs += [(f, d / "ghidra_scripts" / f.name) for f in sorted((KIT / "ghidra_scripts").glob("*.java"))]
    if cfg.get("flatten_cxx"):
        android = KIT / "rec" / "android"
        pairs += [(android / "android_decls.h", d / "rec" / "android_decls.h"),
                  (android / "android_rt.c", d / "rec" / "runtime" / "android_rt.c"),
                  (android / "android_icu.c", d / "rec" / "runtime" / "android_icu.c")]
        pairs += [(f, d / "rec" / "override" / f.name) for f in sorted((android / "override").glob("*.c"))]
        if _is_extractor_plugin(d / cfg["lib"]):
            pairs += [(android / f, d / "rec" / "runtime" / f) for f in EXTRACTOR_RT]
    # swap-in verifier (rec/hybrid)
    pairs += [(f, d / "rec" / "hybrid" / f.name) for f in sorted((KIT / "rec" / "hybrid").iterdir()) if f.is_file()]
    changed = 0
    for src, dst in pairs:
        if dst.exists() and dst.read_bytes() == src.read_bytes():
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)
        changed += 1
        print(f"  updated {dst.relative_to(d)}")
    ok(f"{changed} kit file(s) refreshed in {d}")


def do_decompile(args):
    d, cfg = _proj(args)
    java = os.environ.get("JAVA_HOME", "/Applications/Android Studio.app/Contents/jbr/Contents/Home")
    (d / "ghidra_proj").mkdir(exist_ok=True)
    # C++ libraries: flatten namespaced / overloaded names into unique C identifiers first
    cxx = ["-postScript", "FlattenCxxNames.java"] if cfg.get("flatten_cxx") else []
    rc = _run([GHIDRA / "support/analyzeHeadless", d / "ghidra_proj", "rehost", "-import", d / cfg["lib"], "-overwrite",
               "-max-cpu", "3", "-scriptPath", d / "ghidra_scripts", "-preScript", "ApplyLibcSigs.java",
               "-preScript", "EnableParamId.java",
               # again after analysis: the PLT thunks analysis creates (C++ imports in a class namespace)
               "-postScript", "ApplyLibcSigs.java", *cxx, "-postScript", "ExportJpegPath.java", d / cfg["export"],
               ",".join(cfg["entries"])], d, {"JAVA_HOME": java})
    if rc:
        fatal("Ghidra export failed")
    funcs = list((d / cfg["export"] / "funcs").glob("*.c"))
    ok(f"decompiled {len(funcs)} functions -> {cfg['export']}/funcs")


def do_generate(args):
    d, cfg = _proj(args)
    env = {"READELF": str(NDKBIN / "llvm-readelf"), "OBJDUMP": cfg.get("objdump", str(NDKBIN / "llvm-objdump"))}
    cl = cfg.get("closure", "closure.txt")
    if _run([sys.executable, "rec/closure.py", cfg["export"], cl, "rec/skip.txt"], d, env):
        fatal("closure failed")
    if not (d / cfg["export"] / "globals.tsv").exists():
        # globals referenced by the closure + raw dumps of the initialized blocks (data image)
        java = os.environ.get("JAVA_HOME", "/Applications/Android Studio.app/Contents/jbr/Contents/Home")
        if _run([GHIDRA / "support/analyzeHeadless", d / "ghidra_proj", "rehost", "-process", Path(cfg["lib"]).name,
                 "-noanalysis", "-readOnly", "-scriptPath", d / "ghidra_scripts", "-postScript", "ExportGlobals.java",
                 d / cfg["export"], d / cl], d, {"JAVA_HOME": java}):
            fatal("global export failed")
    gen = d / "rec/gen"
    if gen.exists():
        shutil.rmtree(gen)
    if _run([sys.executable, "rec/gen.py", cfg["export"], cl, cfg["lib"], "rec/gen", "rec/skip.txt"], d, env):
        fatal("generation failed")
    for h in ("ghidra_prelude.h", "manual_decls.h", "android_decls.h"):
        if (d / "rec" / h).exists():
            shutil.copy(d / "rec" / h, gen)
    ok("generated rec/gen (one translation unit per function + data image + relocation fixups)")


def do_llm(args):
    d, cfg = _proj(args)
    rc = _run([sys.executable, "rec/llm_stage.py", ".", args.mode, str(args.budget), *args.functions], d, _llm_env(args, cfg))
    if rc:
        fatal("LLM stage failed")


def _screen(d, cfg, functions_file, out):
    env = {"EMU": cfg.get("device") or "emulator-5554"}
    # rehost.json "verify": {"corpus", "driver", "ldpath", "ref"} selects the on-device differential
    # driver (defaults: Quram's qdiff_android2 over /data/local/tmp/q/c)
    v = cfg.get("verify", {})
    env.update({k: v[j] for k, j in (("QCORPUS", "corpus"), ("QDRIVER", "driver"), ("QLDPATH", "ldpath"),
                                     ("QREF", "ref")) if j in v})
    return _run(["zsh", "rec/hybrid/swap_screen.sh", functions_file, out], d, env)


def do_verify(args):
    d, cfg = _proj(args)
    # also called from do_improve, whose parser has no --standalone flags
    standalone, standalone_only = getattr(args, "standalone", False), getattr(args, "standalone_only", False)
    if not standalone_only:
        if _run([sys.executable, "rec/hybrid/build_hybrid.py", "rec/gen", cfg["lib"], "hybrid"], d):
            fatal("arm64 hybrid build failed")
        fl = "hybrid/functions.txt"
        if args.functions:
            (d / "hybrid/verify_list.txt").write_text("\n".join(args.functions) + "\n")
            fl = "hybrid/verify_list.txt"
        _screen(d, cfg, fl, "hybrid/screen")
        rep = json.loads((d / "hybrid/screen/report.json").read_text())
        c = Counter(r["verdict"] for r in rep)
        ok(f"swap-in screen: {dict(c)}  (report: hybrid/screen/report.json)")
    if standalone or standalone_only:
        # The swap-in screen calls the ORIGINAL for everything outside the closure, so it cannot see a
        # wrong stub or a missing function; the rebuilt library alone on arm64 can.
        if _run(["zsh", "rec/fidelity_android_standalone.sh"], d, {"EMU": cfg.get("device") or "emulator-5554"}):
            fatal("standalone arm64 differential failed")


def do_improve(args):
    """verify -> fix every differs/crash/untranslated function under the swap-in gate -> re-verify"""
    d, cfg = _proj(args)
    env = _llm_env(args, cfg)
    for rnd in range(1, args.rounds + 1):
        do_verify(args)
        rep = json.loads((d / "hybrid/screen/report.json").read_text())
        todo = [r["function"] for r in rep if r["verdict"] in ("differs", "crash")]
        skip = [n for n in (d / "rec/skip.txt").read_text().split() if n]
        todo += [n for n in skip if args.port_untranslated and n not in todo]
        if not todo:
            ok(f"round {rnd}: every exercised function is byte-exact against the original")
            return
        print(f"round {rnd}: {len(todo)} function(s) to fix: {' '.join(todo)}", flush=True)
        _run([sys.executable, "rec/verify_fix.py", ".", str(args.budget), *todo], d, env)
    err(f"stopped after {args.rounds} rounds; see rec/verify_fix.jsonl")


def do_lift(args):
    """instruction-level C translation of the given functions (hand-written NEON, LLM failures)"""
    d, cfg = _proj(args)
    rc = _run([sys.executable, "rec/lift_neon.py", cfg["export"], cfg["lib"], *args.functions], d)
    if rc:
        fatal("lift failed")
    if args.check:
        for f in args.functions:
            _run(["zsh", "rec/lift_check.sh", f, "300"], d)


def do_package(args):
    d, cfg = _proj(args)
    if _run([sys.executable, "rec/package.py", ".", cfg.get("name", "rehosted"), args.project], d):
        fatal("packaging failed")
    p = Path(args.project).resolve()
    p.mkdir(parents=True, exist_ok=True)
    (p / "stitch.json").write_text(json.dumps({"name": p.name, "repo": None, "commit": None,
                                               "local_path": str(d / "src"), "model": cfg.get("model")}, indent=2))
    ok(f"STITCH project {p} (local_path {d / 'src'}): next `stitch gen/infer/test/fuzz` there")


def do_status(args):
    d, cfg = _proj(args)
    reps = sorted(d.glob("hybrid/screen*/report.json"), key=lambda p: p.stat().st_mtime)
    if reps:
        r = json.loads(reps[-1].read_text())
        print(f"swap-in screen ({reps[-1].parent.name}):", dict(Counter(x["verdict"] for x in r)))
        for x in r:
            if x["verdict"] in ("differs", "crash"):
                print(f"  {x['verdict']:8} {x['function']:36} calls={x['calls']} rows_differing={x['rows_differing']}")
    lifted = [p.stem for p in (d / "rec/override").glob("*.c") if "rehost lift" in p.open().readline()]
    if lifted:
        print(f"lifted functions (instruction-level C): {len(lifted)}")
    log = d / "rec/verify_fix.jsonl"
    if log.exists():
        recs = [json.loads(l) for l in log.read_text().splitlines()]
        print(f"verify-fix attempts: {len(recs)}, LLM spend ${recs[-1].get('spent', 0):.2f}")


def register(subparsers):
    p = subparsers.add_parser("rehost", help="Rebuild a binary-only library as instrumentable C and verify it")
    s = p.add_subparsers(dest="rehost_cmd", metavar="<stage>")

    def stage(name, fn, help):
        q = s.add_parser(name, help=help)
        q.add_argument("dir", help="rehost project directory")
        q.set_defaults(func=fn)
        return q

    q = stage("init", do_init, "create a rehost project from a .so")
    q.add_argument("--lib", required=True)
    q.add_argument("--entries", required=True, help="comma-separated exported entry points to rebuild")
    q.add_argument("--stop", help="comma-separated functions to leave out of the closure")
    q.add_argument("--device", help="adb serial of the arm64 device/emulator used as ground truth")
    q.add_argument("-m", "--model")
    q.add_argument("-f", "--force", action="store_true")
    stage("sync", do_sync, "refresh the project's copies of the kit scripts and Android runtime")
    stage("decompile", do_decompile, "Ghidra headless decompilation + export")
    stage("generate", do_generate, "closure + per-function C + data image")
    q = stage("llm", do_llm, "LLM repair/port/retval of functions that do not compile")
    q.add_argument("--mode", choices=["repair", "port", "retval", "audit"], required=True)
    q.add_argument("--budget", type=float, default=10.0)
    q.add_argument("-m", "--model")
    q.add_argument("functions", nargs="*")
    q = stage("verify", do_verify, "per-function swap-in screen against the original on arm64")
    q.add_argument("--standalone", action="store_true",
                   help="also run the rebuilt library alone on arm64 against the original (catches wrong stubs)")
    q.add_argument("--standalone-only", action="store_true", help="only the standalone arm64 differential")
    q.add_argument("functions", nargs="*")
    q = stage("improve", do_improve, "verify-gated LLM fix loop")
    q.add_argument("--budget", type=float, default=25.0)
    q.add_argument("--rounds", type=int, default=3)
    q.add_argument("--port-untranslated", action="store_true", help="also port functions left as stubs")
    q.add_argument("-m", "--model")
    q.add_argument("functions", nargs="*", help="limit verification to these functions")
    q = stage("lift", do_lift, "instruction-level C translation of functions (exact by construction)")
    q.add_argument("--check", action="store_true", help="also run the Unicorn oracle (rec/lift_check.sh)")
    q.add_argument("functions", nargs="+")
    q = stage("package", do_package, "emit a STITCH project (local_path) for the rebuilt library")
    q.add_argument("--project", required=True)
    stage("status", do_status, "summarise verification state")
    p.set_defaults(func=lambda a: p.print_help())
