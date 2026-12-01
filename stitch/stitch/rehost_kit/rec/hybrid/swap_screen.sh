#!/bin/zsh
# Per-function swap-in screen on arm64 Android: for every rehosted function F, run the
# differential driver over the corpus with ONLY F swapped into the original library, and
# compare every (file, format, scale) output hash with the pure original (fidelity/android.txt).
#   swap_screen.sh [functions_file] [out_dir]          (EMU=serial, default emulator-5554)
# out_dir/<F>.out  driver output     out_dir/<F>.err  hybrid-count / hybrid-crash lines + rc
# Each out_dir gets its own device directory (library copy + results), so screens can overlap.
# Driver (defaults: Quram's): QCORPUS=device corpus dir, QDRIVER=command run there with the sorted file
# names (one keyed output row per line), QLDPATH=LD_LIBRARY_PATH that resolves the original library.
Q=${0:A:h:h:h}; cd $Q
fl=${1:-hybrid/functions.txt} out=${2:-hybrid/screen}
A=($HOME/Library/Android/sdk/platform-tools/adb -s ${EMU:-emulator-5554})
mkdir -p $out; rm -f $out/*.out $out/*.err
# unique per project AND out dir (projects are all called rehost/, so the path is hashed in)
d=scr_$(print -rn -- $Q | md5 | cut -c1-8)_${${out//\//_}}
$A shell "rm -rf /data/local/tmp/q/$d && mkdir -p /data/local/tmp/q/$d/res" > /dev/null
$A push ${QHYB:-hybrid/libqhybrid.so} /data/local/tmp/q/$d/ > /dev/null
cut -f1 $fl > $out/list.txt; $A push $out/list.txt /data/local/tmp/q/$d/list.txt > /dev/null
D=/data/local/tmp/q/$d
$A shell "cd ${QCORPUS:-/data/local/tmp/q/c} && for F in \$(cat $D/list.txt); do
  QSWAP=\$F QSWAP_COUNTS=1 LD_LIBRARY_PATH=${QLDPATH:-/data/local/tmp/q} LD_PRELOAD=$D/libqhybrid.so timeout ${QTIMEOUT:-90} ${QDRIVER:-../qdiff_android2} \$(ls | sort) > $D/res/\$F.out 2> $D/res/\$F.err
  echo rc=\$? >> $D/res/\$F.err; done"
$A pull /data/local/tmp/q/$d/res/. $out/ > /dev/null
python3 rec/hybrid/screen_report.py ${QREF:-fidelity/android_all.txt} $out
