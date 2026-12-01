#!/bin/zsh
# Coverage for one finished run directory.
#   cov.sh stitch <cfg> <run_dir>
#   cov.sh lf <cfg> <harness> <run_dir>
S=${0:A:h:h}
target=${2%%_*}   # jsoncpp|libxml2|rlottie
if [ $1 = stitch ]; then
  cfg=$2 run=$3
  img=$($S/scripts/img.sh $cfg cov)
  [ -n "$img" ] && docker image inspect "$img" >/dev/null 2>&1 || { echo "no coverage image for $cfg"; exit 1; }
  docker run --rm --cpus=1 --platform linux/amd64 -v $S/proj/$cfg:/proj:ro -v $run:/run -v $S/scripts/cov_in_container.sh:/c.sh:ro \
    -e MODE=stitch -e TARGET=$target $img bash /c.sh
else
  cfg=$2 h=$3 run=$4
  docker run --rm --cpus=1 --platform linux/amd64 -v $run:/run -v $S/scripts/cov_in_container.sh:/c.sh:ro \
    -e MODE=lf -e TARGET=$target -e BIN=/out/cov/$h lf_$cfg bash /c.sh
fi
