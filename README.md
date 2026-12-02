# STITCH with `stitch rehost`

This is a fork of [STITCH](https://github.com/hgarrereyn/STITCH), the LLM-assisted fuzzer for C and C++ libraries by Harrison Green, Fraser Brown and Claire Le Goues ([paper](https://arxiv.org/abs/2602.18689)). The original README is kept as [README.upstream.md](README.upstream.md).

The fork adds one feature: **`stitch rehost`**. STITCH needs source code, because it compiles the target with its own coverage and sanitizer instrumentation. `stitch rehost` takes a library that exists only as an AArch64 Android binary, rebuilds it as C, checks the rebuild against the original binary, and hands it to STITCH as a normal project.

The two-part write-up of how this works and how it performed, with all numbers and logs:

- [Part 1 — When the LLM writes the fuzzer: STITCH vs libFuzzer on three C/C++ libraries](https://djini.ai/posts/stitch-llm-fuzzer-vs-libfuzzer/)
- [Part 2 — When there is no source: STITCH rehost finds 3 zero-days in Samsung's closed-source media libraries](https://djini.ai/posts/stitch-rehost-samsung-zero-days/)

No third-party binaries, decompiled code, crash inputs or API keys are in this repository. You supply the library you want to fuzz.

## Contents

| Path | What it is |
|---|---|
| `stitch/` | The `stitch` CLI. `stitch/stitch/commands/rehost.py` is the new subcommand. |
| `stitch/stitch/rehost_kit/` | The rehost machinery that `stitch rehost init` copies into a project: Ghidra scripts, C generator, LLM stages, swap-in verifier, AArch64-to-C lifter, Android runtime shim. |
| `stitchi/`, `stitch_core/`, `stitch_libafl/` | Upstream STITCH internals (inference pipeline, core, LibAFL fuzzer), with small fixes listed under [Changes to upstream](#changes-to-upstream). |
| `experiments/part1/` | Scripts, libFuzzer baselines and STITCH projects for the STITCH vs libFuzzer comparison on jsoncpp, libxml2 and rlottie. |
| `tools/guardmalloc.c` | `LD_PRELOAD` page-guard allocator for Android, used to make heap overruns fault on a device. |

## 1. Requirements

For fuzzing a library that has source (upstream STITCH):

- Python 3.10 or newer, Git
- Docker with `linux/amd64` support, running
- An API key for an OpenAI-compatible endpoint

For `stitch rehost`, also:

- [Ghidra](https://ghidra-sre.org/) 11.x and a JDK that runs it
- Android NDK r29 (`aarch64` clang, `llvm-objdump`, `llvm-readelf`)
- `adb`, and one arm64 Android device or emulator that can load the original library
- `zsh` (the kit's shell scripts use it)
- Optional: `pip install unicorn` for `stitch rehost lift --check`

The first STITCH run builds its Docker images. On Apple Silicon the x86-64 image is built under emulation and takes about 15 minutes.

## 2. Build and install

```bash
git clone https://github.com/mobilehackinglab/stitch-rehost stitch-rehost
cd stitch-rehost
python3 -m venv venv
./venv/bin/pip install ./stitch
./venv/bin/stitch --help
./venv/bin/stitch rehost --help
```

Set the model endpoint. For OpenAI:

```bash
export OPENAI_API_KEY="your-api-key"
```

For OpenRouter or another OpenAI-compatible service:

```bash
export OPENAI_API_KEY="your-api-key"
export OPENAI_BASE_URL="https://openrouter.ai/api/v1"
```

Tell the rehost stages where the tools are. These are the defaults they look for if the variables are not set:

```bash
export GHIDRA_HOME="$HOME/Research/ghidra_11.4.2_PUBLIC"
export ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/29.0.14206865"
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
```

Never commit a key. `.llm.env` files are ignored by Git; see `experiments/part1/.llm.env.example`.

## 3. Run the fuzzer on a library with source

This is unchanged upstream STITCH.

```bash
# Create a project. The commit is pinned in stitch.json.
./venv/bin/stitch init https://github.com/open-source-parsers/jsoncpp
cd open-source-parsers_jsoncpp

# LLM agent writes a Dockerfile that builds the library with STITCH's compilers.
../venv/bin/stitch gen -m openai/gpt-5

# Check that the build configuration works.
../venv/bin/stitch test

# LLM pipeline writes the harness specification: harnesses/harn1/harness.json
../venv/bin/stitch infer -m openai/gpt-5 --name harn1 --threads 4

# Fuzz. No LLM is used here. One CPU, five minutes, crashes kept in out/demo/crashes/.
STITCH_DOCKER_EXTRA="--cpus=1" ../venv/bin/stitch fuzz --name harn1 --no-triage \
  --hard-rss-limit-mb 2048 -o out/demo --time-limit-seconds 300

# Replay one crashing call graph.
../venv/bin/stitch bugs exec -n harn1 -t out/demo/crashes/<graph file>
```

Without `--no-triage` and `-o`, `stitch fuzz --name harn1` runs a managed campaign with automatic triage; reports go to `harnesses/harn1/campaign/reports/`. Press Ctrl+C to stop and rerun the command to resume. See [docs/cli-reference.md](docs/cli-reference.md) for every flag of the upstream commands; `stitch rehost` is documented in section 4 of this README.

## 4. Run the feature: `stitch rehost` on a binary-only library

The stages run in this order. Each one is a single command; the project directory is the first argument.

| Stage | What it does | Uses an LLM |
|---|---|---|
| `init` | Creates the project, copies the kit into it, writes `rehost.json` | no |
| `decompile` | Runs Ghidra headless and exports one C file per reachable function | no |
| `generate` | Turns the export into a tree that compiles: one file per function, data image, relocation fixups | no |
| `llm` | Repairs functions that do not compile, ports ones Ghidra could not express, recovers lost return values | yes |
| `verify` | Swaps each rebuilt function, alone, into the original library on arm64 and compares outputs | no |
| `lift` | Translates a function instruction by instruction from the machine code | no |
| `improve` | Loop: verify, lift or LLM-fix what differs, verify again | yes |
| `package` | Writes a STITCH project for the rebuilt library | no |
| `status` | Prints the verification state and LLM spend | no |
| `sync` | Refreshes a project's copy of the kit after you update this repository | no |

### Step 1. Get the library

Pull it from a device you are allowed to test, and note its hash. Every later result is about this exact file.

```bash
adb -s <serial> pull /system/lib64/<library>.so .
shasum -a 256 <library>.so
```

### Step 2. Create the project

`--entries` lists the exported functions you want to fuzz; everything reachable from them is rebuilt. Use `'*'` for every export. `--stop` cuts the call graph at functions you do not need. `--device` is the adb serial used for verification.

```bash
./venv/bin/stitch rehost init myproj --lib <library>.so \
  --entries ExportedFunctionA,ExportedFunctionB \
  --stop UnrelatedFunction \
  --device emulator-5554 -m openai/gpt-5
```

### Step 3. Decompile

One command; Ghidra runs without a GUI. Output goes to `myproj/export/`.

```bash
./venv/bin/stitch rehost decompile myproj
```

### Step 4. Generate a tree that builds

```bash
./venv/bin/stitch rehost generate myproj
```

The summary line reports how many functions were generated and how many files fail to compile.

### Step 5. Repair with the LLM

Run the modes you need, then regenerate. `--budget` is a spending limit in US dollars (default 10).

```bash
./venv/bin/stitch rehost llm myproj --mode repair     # functions with compile errors
./venv/bin/stitch rehost llm myproj --mode port       # functions Ghidra could not express
./venv/bin/stitch rehost llm myproj --mode retval     # return values Ghidra typed as void
./venv/bin/stitch rehost generate myproj
```

Replies are cached in `myproj/rec/llm_cache/`, with a cost ledger.

### Step 6. Provide a differential driver and reference output

Verification compares the rebuild with the original, so it needs a small program that calls the library on each corpus file and prints one line per output (for example a hash of the decoded pixels). `myproj/fidelity/qdiff_example.c` is the driver we used for a JPEG decoder; adapt it to your library's entry points. For Android media extractor plugins the kit already provides a driver API (`rec/runtime/extractor_api.h`).

Build the driver with the NDK, push it and a corpus to the device under `/data/local/tmp`, run it against the original library, and save the output as the reference. Then point the project at it in `myproj/rehost.json`:

```json
"verify": {
  "corpus": "/data/local/tmp/q/c",
  "driver": "../my_driver",
  "ldpath": "..",
  "ref": "fidelity/android.txt"
}
```

### Step 7. Verify, lift and improve

```bash
# Screen every function, alone, inside the original binary.
./venv/bin/stitch rehost verify myproj

# Also run the rebuilt library alone on arm64. This catches wrong stubs.
./venv/bin/stitch rehost verify myproj --standalone

# Translate one function from the machine code; --check compares it with Unicorn.
./venv/bin/stitch rehost lift myproj FUN_0034db60 --check

# Fix everything the screen flags: lift first, then LLM, accepted only when exact.
./venv/bin/stitch rehost improve myproj --budget 60

./venv/bin/stitch rehost status myproj
```

A function is reported as `exact` only if the corpus called it and every output was byte-identical. `unexercised` means the corpus never reached it. Rejected LLM attempts are kept in `myproj/rec/rejected/` and logged in `myproj/rec/verify_fix.jsonl`.

### Step 8. Package and fuzz

```bash
./venv/bin/stitch rehost package myproj --project proj/my_rehosted
cd proj/my_rehosted
../../venv/bin/stitch test
../../venv/bin/stitch infer --name harn1 -m openai/gpt-5
STITCH_DOCKER_EXTRA="--cpus=1" ../../venv/bin/stitch fuzz --name harn1 --no-triage \
  --hard-rss-limit-mb 4096 -o ../../out/my_rehosted --time-limit-seconds 7200
```

### Step 9. Replay every crash on the device

A crash on the rebuild is a lead, not a finding. Replay the input against the original library on the device before you count it. In our runs, crashes that came from a rebuild error ran clean on the phone every time.

Report anything you find to the library's vendor before publishing it.

## 5. Reproduce the STITCH vs libFuzzer experiments

`experiments/part1/` holds what was used for the comparison on jsoncpp, libxml2 and rlottie. The scripts expect this layout, so run them from `experiments/part1/` with the virtual environment linked there:

```bash
cd experiments/part1
ln -s ../../venv venv
cp .llm.env.example .llm.env        # then put your key in it
mkdir -p out logs
```

| Path | What it is |
|---|---|
| `proj/<target>_<latest or vuln>/` | STITCH projects: pinned commit, Dockerfile, and the LLM-written `harnesses/harn1/harness.json` |
| `lf/build_lf.sh`, `lf/Dockerfile` | libFuzzer baselines, built with ASan and with source coverage |
| `scripts/job.sh` | One campaign: `zsh scripts/job.sh stitch jsoncpp_vuln 1 3600` |
| `scripts/triage*.sh`, `scripts/replay_stitch.sh` | Crash replay under ASan |
| `scripts/cov*.sh` | Coverage of each fuzzer's corpus with `llvm-cov` |
| `scripts/metrics.py`, `scripts/classify.py` | Numbers and crash buckets from the logs |

## Changes to upstream

Besides `stitch rehost`, the fork carries these small changes:

- `stitch.Dockerfile`: `cargo install --locked`, so the toolchain image builds with the pinned lockfile.
- `OPENAI_BASE_URL` is passed into the containers, so any OpenAI-compatible endpoint works.
- `STITCH_DOCKER_EXTRA` adds arguments to `docker run`, for example `--cpus=1`.
- Fixes in the generator-building and data-classification steps of `stitch infer`.

## Limits

- AArch64 Android libraries only.
- `verify` proves a function only on the inputs in your corpus. Check the `unexercised` count before trusting a result.
- The rebuilt source is a derivative of the binary you gave it. Check that you have the right to analyse that binary, and do not redistribute the generated tree unless you have the right to.
- The kit was developed against Samsung's JPEG codec, and some generated-file and symbol names (`quram_*`, `QURAM_LOG`) still reflect that target. They are cosmetic; every stage takes its target from the project, not from those names.

## License

The `stitch rehost` additions (`stitch/stitch/commands/rehost.py`, `stitch/stitch/rehost_kit/`) are by Mobile Hacking Lab.

Upstream STITCH did not contain a license file at the commit this fork is based on (`4b31cde`). Check the upstream repository for its current terms before redistributing.

## Credits

STITCH is by Harrison Green, Fraser Brown and Claire Le Goues (Carnegie Mellon University). The rehost stages build on Ghidra, LibAFL and Unicorn.
