#!/bin/zsh
# Re-run all LLM steps after the reboot: rlottie gen, then 3 infers in parallel.
W=${0:A:h:h}; cd $W/proj; source $W/scripts/llmenv.sh
zsh $W/scripts/spend.sh before-llm-setup
rm -rf samsung_rlottie && $W/venv/bin/stitch init https://github.com/Samsung/rlottie > $W/logs/rlottie_init.log 2>&1
sed -i '' 's#"model": null#"model": "openai/gpt-5"#' samsung_rlottie/stitch.json
(cd samsung_rlottie && time $W/venv/bin/stitch gen -m openai/gpt-5) > $W/logs/rlottie_gen.log 2>&1 || { echo GEN FAILED; exit 1; }
zsh $W/scripts/spend.sh after-rlottie-gen
for c in rlottie_latest rlottie_vuln; do rm -rf $c; cp -R samsung_rlottie $c; done
python3 -I - <<'PY'
import json
for c,commit in [('rlottie_latest','ea06d2f29ba01b8d06c00a838d107f5e484ae59b'),('rlottie_vuln','bf3d272df3916a0c34575ac8286cb0fe672fd0d4')]:
    p=c+'/stitch.json'; d=json.load(open(p)); d['name']=c; d['commit']=commit; json.dump(d,open(p,'w'),indent=2)
PY
sed -i '' 's#    -DLOTTIE_TEST=OFF \&\& \\#    -DLOTTIE_TEST=OFF -DCMAKE_CXX_FLAGS="-include limits" \&\& \\#' rlottie_vuln/config/Dockerfile
grep -q 'include limits' rlottie_vuln/config/Dockerfile || echo "WARN: -include limits not applied to rlottie_vuln Dockerfile"
for c in rlottie_latest:4 rlottie_vuln:4 libxml2_vuln:8; do
  (cd ${c%%:*} && time $W/venv/bin/stitch infer -m openai/gpt-5 --name harn1 --threads ${c##*:}; echo "exit $?") > $W/logs/${c%%:*}_infer.log 2>&1 &
done
wait
zsh $W/scripts/spend.sh after-3-infers
echo LLM-SETUP-DONE
