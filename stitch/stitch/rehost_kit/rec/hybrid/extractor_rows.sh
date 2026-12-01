#!/system/bin/sh
# Swap-in screen driver for a media extractor plugin (MediaExtractorPluginApi v3): one keyed row per
# file, "<file> <md5 of extract_digest's full output> rc=<exit>", so screen_report.py can compare rows.
# Each file runs in its own process: a crash costs that row only (the hybrid's crash report goes to stderr).
#   EXTRACT=<extract_digest on the device> PLUGIN=<installed plugin .so> extractor_rows.sh <file>...
t=${TMPDIR:-/data/local/tmp}/rows.$$
for f in "$@"; do
  $EXTRACT $PLUGIN "$f" > $t; rc=$?
  echo "$f $(md5sum < $t | cut -d' ' -f1) rc=$rc"
done
rm -f $t
