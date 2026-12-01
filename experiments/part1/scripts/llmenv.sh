# source me: exports OpenRouter creds for STITCH's OpenAI client
set -a; . ${0:A:h}/../.llm.env; set +a
export OPENAI_API_KEY=$OPENROUTER_API_KEY OPENAI_BASE_URL=https://openrouter.ai/api/v1
