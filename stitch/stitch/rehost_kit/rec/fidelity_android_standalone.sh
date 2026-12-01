#!/bin/zsh
# The rebuilt library ALONE on arm64 Android: the packaged src/ tree compiled with the NDK
# (-fsigned-char, own data image, no original code mapped), the same qdiff driver, the same corpus
# -> fidelity/arm64_standalone.txt, compared with the original's fidelity/android_fid.txt.
Q=${0:A:h:h}; cd $Q
NDK=$HOME/Library/Android/sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin
A=($HOME/Library/Android/sdk/platform-tools/adb -s ${EMU:-emulator-5554})
B=fidelity/debug/arm64_standalone
mkdir -p $B; find $B -mindepth 1 -delete; cp -r src/. $B/
(cd $B && CFLAGS="-O1 -g -fsigned-char" make -j8 CC=$NDK/aarch64-linux-android31-clang AR=$NDK/llvm-ar libquram.a > build.log 2>&1 &&
  $NDK/aarch64-linux-android31-clang -O1 -g -fsigned-char ../../qdiff.c -L. -lquram -lm -o qdiff_sa) || exit 1
$A push $B/qdiff_sa /data/local/tmp/q/ > /dev/null
$A shell 'cd /data/local/tmp/q/c && for f in $(ls | sort); do timeout 60 ../qdiff_sa $f 2>/dev/null || echo "$f CRASH rc=$?"; done' > fidelity/arm64_standalone.txt
python3 rec/fidelity_compare.py fidelity/${REF:-android_fid.txt} fidelity/arm64_standalone.txt
