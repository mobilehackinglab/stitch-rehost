"""OpenRouter chat call with an on-disk cache and a per-call cost ledger.

Every response is cached under <cache_dir>/<sha256(model+messages)>.json, so re-running a
stage costs nothing for inputs it has already seen. Each billed call appends one JSON line
(time, tag, tokens, cost in USD as reported by OpenRouter) to <cache_dir>/ledger.jsonl.
"""
import hashlib, json, os, time

from openai import OpenAI

MODEL = os.environ.get('REHOST_MODEL', 'openai/gpt-5')


class LLM:
    def __init__(self, cache_dir, budget_usd):
        self.cache_dir = cache_dir
        self.budget = budget_usd
        os.makedirs(cache_dir, exist_ok=True)
        self.client = OpenAI()  # OPENAI_API_KEY / OPENAI_BASE_URL from scripts/llmenv.sh

    def spent(self):
        path = os.path.join(self.cache_dir, 'ledger.jsonl')
        if not os.path.exists(path):
            return 0.0
        return sum(json.loads(l).get('cost') or 0 for l in open(path))

    def chat(self, tag, system, user, effort='medium'):
        key = hashlib.sha256(json.dumps([MODEL, effort, system, user]).encode()).hexdigest()
        path = os.path.join(self.cache_dir, key + '.json')
        if os.path.exists(path):
            return json.load(open(path))['text']
        if self.spent() >= self.budget:
            raise RuntimeError(f'LLM budget of ${self.budget} reached')
        t0 = time.time()
        r = self.client.chat.completions.create(
            model=MODEL,
            messages=[{'role': 'system', 'content': system}, {'role': 'user', 'content': user}],
            extra_body={'usage': {'include': True}, 'reasoning': {'effort': effort}},
        )
        text = r.choices[0].message.content or ''
        u = r.usage.model_dump() if r.usage else {}
        rec = {'time': time.strftime('%F %T'), 'tag': tag, 'secs': round(time.time() - t0, 1),
               'prompt_tokens': u.get('prompt_tokens'), 'completion_tokens': u.get('completion_tokens'),
               'cost': u.get('cost')}
        json.dump({'text': text, 'meta': rec}, open(path, 'w'))
        with open(os.path.join(self.cache_dir, 'ledger.jsonl'), 'a') as f:
            f.write(json.dumps(rec) + '\n')
        return text
