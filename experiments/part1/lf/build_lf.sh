#!/bin/bash
# Builds libFuzzer (ASan) and coverage variants of the baseline harnesses.
# Runs inside stitch_base (same OS + clang-17 as STITCH).
# Usage: build_lf.sh <target> <repo> <commit>
# Output: /out/asan/<harness>, /out/cov/<harness>, /out/dict/<harness>.dict
set -euxo pipefail
TARGET=$1 REPO=$2 COMMIT=$3
export CC=clang-17 CXX=clang++-17
git clone -q "$REPO" /src/t && cd /src/t && git checkout -q "$COMMIT"
mkdir -p /out/asan /out/cov /out/dict
cp -r /src/t /src/pristine

build_variant() {  # $1 = asan|cov
  local V=$1 CF LF
  if [ "$V" = asan ]; then
    CF="-g -O1 -fno-omit-frame-pointer -fsanitize=address,fuzzer-no-link"
    LF="-fsanitize=address,fuzzer"
  else
    CF="-g -O0 -fprofile-instr-generate -fcoverage-mapping"
    LF="-fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping"
  fi
  rm -rf /src/b && cp -r /src/pristine /src/b && cd /src/b
  case $TARGET in
  jsoncpp)
    cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$CF" -DCMAKE_CXX_FLAGS="$CF" \
      -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_OBJECT_LIBS=OFF \
      -DJSONCPP_WITH_TESTS=OFF -DJSONCPP_WITH_POST_BUILD_UNITTEST=OFF -DJSONCPP_WITH_EXAMPLE=OFF
    cmake --build build
    $CXX $CF -std=c++17 -Iinclude -c src/test_lib_json/fuzz.cpp -o fuzz.o
    $CXX $LF fuzz.o build/lib/libjsoncpp.a -o /out/$V/jsoncpp_fuzzer
    cp src/test_lib_json/fuzz.dict /out/dict/jsoncpp_fuzzer.dict ;;
  libxml2)
    # Same library configuration as STITCH's libxml2 Dockerfile
    cmake -S . -B build -G Ninja -DBUILD_SHARED_LIBS=OFF \
      -DCMAKE_C_FLAGS="$CF" -DCMAKE_INSTALL_PREFIX=/src/inst \
      -DLIBXML2_WITH_PROGRAMS=OFF -DLIBXML2_WITH_TESTS=OFF \
      -DLIBXML2_WITH_ZLIB=OFF -DLIBXML2_WITH_ICONV=OFF -DLIBXML2_WITH_PYTHON=OFF
    cmake --build build --target install
    INC="-I/src/inst/include/libxml2 -Ifuzz"
    $CC $CF $INC -c fuzz/fuzz.c -o fuzz.o
    for h in api xml reader schema; do
      $CC $CF $INC -c fuzz/$h.c -o $h.o
      $CXX $LF $h.o fuzz.o /src/inst/lib/libxml2.a -lm -pthread -o /out/$V/libxml2_$h
      [ -f fuzz/$h.dict ] && cp fuzz/$h.dict /out/dict/libxml2_$h.dict || true
    done ;;
  rlottie)
    cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$CF" -DCMAKE_CXX_FLAGS="$CF" -DBUILD_SHARED_LIBS=OFF \
      -DLOTTIE_TEST=OFF -DLOTTIE_EXAMPLE=OFF
    cmake --build build
    $CXX $CF -std=c++14 -Iinc -c /harness/render_fuzz.cpp -o fuzz.o
    $CXX $LF fuzz.o build/librlottie.a -pthread -o /out/$V/rlottie_render ;;
  esac
}
build_variant asan
build_variant cov
cp -r /src/pristine /out/src    # sources at the exact path used for coverage mapping (/src/b)
ls -la /out/asan /out/cov /out/dict
