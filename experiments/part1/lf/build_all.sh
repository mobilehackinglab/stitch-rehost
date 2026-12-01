#!/bin/zsh
# tag  target  repo  commit
cd ${0:A:h}
while read tag t repo commit; do
  echo "=== $tag"; docker build --platform linux/amd64 -q -t lf_$tag --build-arg TARGET=$t --build-arg REPO=$repo --build-arg COMMIT=$commit . > logs_$tag.txt 2>&1 && echo OK || { echo FAIL; tail -30 logs_$tag.txt; }
done <<'LIST'
jsoncpp_latest jsoncpp https://github.com/open-source-parsers/jsoncpp b511d9e64956db998b74909df112ac8c8f41d6ff
jsoncpp_vuln jsoncpp https://github.com/open-source-parsers/jsoncpp 89e2973c754a9c02a49974d839779b151e95afd6
libxml2_latest libxml2 https://gitlab.gnome.org/GNOME/libxml2.git 98194640b80a8d04b5af22b077ffd8368a9568cf
libxml2_vuln libxml2 https://gitlab.gnome.org/GNOME/libxml2.git de918d45e1b2276a28a4cd32bcf556bef65284e4
rlottie_latest rlottie https://github.com/Samsung/rlottie ea06d2f29ba01b8d06c00a838d107f5e484ae59b
rlottie_vuln rlottie https://github.com/Samsung/rlottie bf3d272df3916a0c34575ac8286cb0fe672fd0d4
LIST
