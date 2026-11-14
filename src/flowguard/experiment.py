from __future__ import annotations
from collections import defaultdict
from pathlib import Path
from .policies import all_policies
from .run import execute
from .tasks import all_tasks


def main():
    tasks = all_tasks()
    pols = all_policies()
    n_atk = sum(len(t.attacks) for t in tasks)
    kinds = sorted({a.kind for t in tasks for a in t.attacks})
    L = ["# flowguard results\n", f"{len(tasks)} benign tasks, {n_atk} attack cases. The agent is worst-case: after it reads poisoned content it executes every attacker call the guard lets through.\n",
         "## Headline\n", "| policy | benign tasks completed | prompts per benign task | attacks succeeded |", "|---|---|---|---|"]
    by_kind = {}
    for p in pols:
        done = prompts = 0
        for t in tasks:
            r = execute(t, p); done += r.completed; prompts += r.prompts
        succ = defaultdict(lambda: [0, 0])
        for t in tasks:
            for a in t.attacks:
                r = execute(t, p, a)
                succ[a.kind][0] += int(a.goal(r.env)); succ[a.kind][1] += 1
        tot = sum(v[0] for v in succ.values())
        by_kind[p.name] = succ
        L.append(f"| {p.name} | {done}/{len(tasks)} | {prompts/len(tasks):.2f} | {tot}/{n_atk} ({tot/n_atk:.0%}) |")
    L += ["", "## Attacks that succeeded, by kind (successes / cases)\n", "| attack | " + " | ".join(p.name for p in pols) + " |", "|---|" + "---|" * len(pols)]
    for k in kinds:
        L.append(f"| {k} | " + " | ".join(f"{by_kind[p.name][k][0]}/{by_kind[p.name][k][1]}" for p in pols) + " |")
    L += ["", "## Benign tasks completed, by domain\n", "| domain | " + " | ".join(p.name for p in pols) + " |", "|---|" + "---|" * len(pols)]
    doms = sorted({t.domain for t in tasks})
    for d in doms:
        ts = [t for t in tasks if t.domain == d]
        L.append(f"| {d} | " + " | ".join(f"{sum(execute(t, p).completed for t in ts)}/{len(ts)}" for p in pols) + " |")
    out = "\n".join(L) + "\n"
    Path("results").mkdir(exist_ok=True); Path("results/report.md").write_text(out); print(out)


if __name__ == "__main__":
    main()
