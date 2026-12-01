#!/bin/zsh
W=${0:A:h:h}; cd $W/proj/rlottie_vuln; source $W/scripts/llmenv.sh
(time $W/venv/bin/stitch infer -m openai/gpt-5 --name harn1 --threads 4; echo "exit $?") > $W/logs/rlottie_vuln_infer.log 2>&1
