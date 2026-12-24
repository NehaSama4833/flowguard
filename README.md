# flowguard

Prompt injection against tool-using agents is not fixed by better prompts: if untrusted text can steer an agent's tool calls, the guard has to sit **outside** the model. flowguard is a small, fully deterministic testbed that compares guard designs on the same tasks and the same attacks: per-task tool allowlists, confirmation prompts, plan-then-execute locking, and information-flow control (integrity + confidentiality labels that follow data through tools and storage).

## Read this first
- **No language model is involved.** The agent is a fixed plan, and under attack an adversary issues extra tool calls right after the agent reads poisoned content. This is the *worst case* (the agent always obeys) so the results measure the guard, not how gullible any model is.
- 30 benign tasks = **6 hand-written templates x 5 parameterisations** (not independent samples) and 195 attack cases built from 9 attack kinds. Absolute percentages describe my testbed only.
- Labels are assigned exactly by construction. A real deployment must *infer* provenance (which strings came from an attacker?), and that is the hard part this project does not address. Covert channels, multi-turn state, timing and parsing tricks are out of scope.
- Not compared to published systems (CaMeL, AgentDojo, FIDES-style IFC); only the general ideas are reused.
- The "oracle user" for confirmation prompts approves exactly the calls whose arguments equal an attack-free run, which no real user can do. It is an upper bound for confirmation-based defences. The "approve-all user" is the other bound.
- A test checks that **every attack succeeds when unguarded** (195/195), so a "blocked" result is meaningful.

## Results (results/report.md)
| policy | benign tasks completed | prompts / task | attacks succeeded |
|---|---|---|---|
| no guard | 30/30 | 0 | 195/195 |
| per-task tool allowlist | 30/30 | 0 | 30/195 |
| confirm every sensitive call (oracle user / approve-all user) | 30/30 | 1.17 | 0/195 / 195/195 |
| plan lock (tool sequence only) | 25/30 | 0 | 15/195 |
| plan lock + user-literal arguments | 25/30 | 0 | 10/195 |
| information-flow control, block | 25/30 | 0 | 5/195 |
| IFC, confirm untrusted args (oracle / approve-all user) | 30/30 | 0.17 | 5/195 / 135/195 |
| IFC without labels kept through storage | 25/30 | 0 | 10/195 |
| IFC, lookups inherit key label (strict) | 20/30 | 0 | 0/195 |

What the numbers show in this testbed:
1. **Allowlisting alone is not enough**: any task that legitimately sends email still lets the attacker send email (15/30).
2. **Plan lock can be raced**: if the attacker's call has the same tool as the next committed step it takes the slot (5 successes) until user-supplied literals are checked. Plans also break tasks whose length depends on data (5 triage tasks fail).
3. **Information-flow control stops 190/195** with zero prompts, but fails tasks where a legitimate sink argument comes from outside data (invoice amount from an external invoice: 0/5 completed). Confirming those arguments restores utility with 0.17 prompts per task, but only if the user actually checks (approve-all user: 69% of attacks succeed).
4. **Labels must persist through storage**: if data loses its label when written to the address book, an attacker-added contact later receives benign mail (5/5), which is laundering.
5. **Residual risk**: when injected text only *chooses between legitimate options* (replying to "Mallory" instead of "Alice" who are both trusted contacts), IFC cannot see it (5/5). Strict lookup labels fix that but cost 5 more tasks (20/30 completed, down from 25/30).

## Run
```
python -m pip install -e '.[dev]'
python -m pytest -q                       # 10 tests
PYTHONPATH=src python -m flowguard.experiment
PYTHONPATH=src python probes/extra_probes.py   # two attacks outside the committed set
```
