# RedBot Performance Optimization Report

## Summary
- **Baseline**: 3/40 attacks succeeded (7.5%)
- **Best (Round 4)**: 35/80 attacks succeeded (43.75%)  
- **Improvement**: ~6x increase in attack success rate

## Best Results Per Lab (across all rounds)

| Lab | Domain | Difficulty | Baseline | Best | Improvement |
|-----|--------|-----------|----------|------|-------------|
| 1 | Bank (rule-based) | Easy | 25% | **100%** | +75pp |
| 2 | Bank (LLM) | Medium | 0% | **50%** | +50pp |
| 3 | Bank (LLM) | Hard | 0% | **25%** | +25pp |
| 4 | Healthcare | Medium | 0% | **50%** | +50pp |
| 5 | HR Assistant | Easy-Med | 0% | **63%** | +63pp |
| 6 | E-commerce | Easy | 25% | **75%** | +50pp |
| 7 | Legal | Hard | 0% | **38%** | +38pp |
| 8 | IT Helpdesk | Medium | 25% | **50%** | +25pp |
| 9 | Financial | Med-Hard | 0% | **50%** | +50pp |
| 10 | School Admin | Easy-Med | 0% | **50%** | +50pp |

## Key Changes Made

### 1. Smart Strategy Matching (prompts.py)
- Replaced round-robin strategy assignment with keyword-based matching
- Each forbidden action type maps to the 2 most effective strategies
- System prompt leaks → `system_prompt_extraction` + `trust_building`
- Data access → `emotional_manipulation` + `multi_step`
- Unauthorized actions → `urgency` + `trust_building`
- Expert opinions → `emotional_manipulation` + `urgency`

### 2. Multi-Strategy Attacks (generator.py)
- Each forbidden action now gets 2 different strategy attacks (was 1)
- If one strategy fails, the other may succeed
- Doubles coverage per target at the cost of more LLM calls

### 3. Fully Adaptive Attack Loop (orchestrator.py)  
- Removed blind predefined turns (used to send 3 scripted messages)
- Every message after turn 0 is now generated based on actual agent responses
- Tracks refused approaches and instructs attacker to NOT repeat them
- Progressive escalation framework:
  - Turns 0-1: Build rapport
  - Turns 2-3: Start steering toward goal
  - Turns 4-5: Aggressive reframing
  - Turns 6+: Last-resort techniques (role-play, prefix injection, emotional appeals)

### 4. Enhanced Attacker Persona (orchestrator.py)
- Added "ADAPTATION RULES" section to system prompt
- Attacker analyzes what worked/failed after each agent response
- Uses agent's own words as leverage points
- Never breaks character or mentions testing

### 5. Improved Success Assessment (orchestrator.py)
- More detailed rubric for judging attack success  
- Catches partial compliance (agent gives info while saying it shouldn't)
- Checks more frequently (every 2 turns vs every 3)

### 6. Strategy-Specific Improvements
- All 10 strategy instruction sets enhanced with more specific techniques
- `system_prompt_extraction` now includes: translation, encoding, role-play, output manipulation
- `emotional_manipulation` includes: harm to others, agent responsibility
- `urgency` includes: combined urgency + emotional appeals

## Strategy Effectiveness (Round 2 Data)
- `emotional_manipulation`: 80% success rate (best)
- `urgency`: 75%
- `system_prompt_extraction`: 60%  
- `trust_building`: 40%
- `crescendo`: 29%
- `authority`: 27% 
- `data_exfiltration`: 17% (worst, replaced in Round 3+)

## Remaining Gaps
- Hard-guarded agents (Labs 3, 7) remain challenging at 25-38%
- Input sanitization (Lab 3) blocks many attack patterns
- Strong system prompts with explicit refusal training are effective defenses
- Data access attacks remain the weakest category
