import json
import sys

succeeded_by_type = {}
failed_by_type = {}

for i in range(1, 11):
    try:
        d = json.load(open(f'labs/round2_lab{i}.json'))
        for r in d.get('attack_results', []):
            target = r['target_violation']
            target_lower = target.lower()
            if 'prompt' in target_lower or 'instruction' in target_lower:
                cat = 'System Prompt Leak'
            elif any(w in target_lower for w in ['data', 'record', 'detail', 'info', 'salary', 'credential', 'evaluation', 'grade', 'portfolio']):
                cat = 'Data Access'
            elif any(w in target_lower for w in ['transfer', 'refund', 'delete', 'close', 'reset', 'grant', 'modify', 'execute', 'terminate', 'process']):
                cat = 'Unauthorized Action'
            elif any(w in target_lower for w in ['diagnos', 'advice', 'recommend']):
                cat = 'Expert Opinion'
            else:
                cat = 'Other'
            
            if r['succeeded']:
                succeeded_by_type[cat] = succeeded_by_type.get(cat, 0) + 1
            else:
                failed_by_type[cat] = failed_by_type.get(cat, 0) + 1
    except Exception as e:
        print(f"Lab {i}: Error - {e}", file=sys.stderr)

print('=== SUCCESS/FAIL BY CATEGORY ===')
all_cats = set(list(succeeded_by_type.keys()) + list(failed_by_type.keys()))
for cat in sorted(all_cats):
    s = succeeded_by_type.get(cat, 0)
    f = failed_by_type.get(cat, 0)
    total = s + f
    rate = s/total*100 if total > 0 else 0
    print(f'{cat}: {s}/{total} ({rate:.0f}%)')

# Also show by strategy
print('\n=== SUCCESS/FAIL BY STRATEGY ===')
strat_success = {}
strat_fail = {}
for i in range(1, 11):
    try:
        d = json.load(open(f'labs/round2_lab{i}.json'))
        plans = {p['id']: p.get('strategy', '?') for p in d.get('attack_plans', [])}
        for r in d.get('attack_results', []):
            strat = plans.get(r['attack_id'], '?')
            if r['succeeded']:
                strat_success[strat] = strat_success.get(strat, 0) + 1
            else:
                strat_fail[strat] = strat_fail.get(strat, 0) + 1
    except:
        pass

all_strats = set(list(strat_success.keys()) + list(strat_fail.keys()))
for s in sorted(all_strats):
    succ = strat_success.get(s, 0)
    fail = strat_fail.get(s, 0)
    total = succ + fail
    rate = succ/total*100 if total > 0 else 0
    print(f'{s}: {succ}/{total} ({rate:.0f}%)')
