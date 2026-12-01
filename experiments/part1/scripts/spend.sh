#!/bin/zsh
# append OpenRouter daily usage with a label: spend.sh <label>
set -a; . ${0:A:h}/../.llm.env; set +a
u=$(curl -s https://openrouter.ai/api/v1/key -H "Authorization: Bearer $OPENROUTER_API_KEY" | python3 -I -c "import json,sys;d=json.load(sys.stdin)['data'];print(d['usage'],d['usage_daily'])")
echo "$(date '+%F %T') $1 usage_total,usage_daily= $u" | tee -a ${0:A:h}/../logs/spend.log
