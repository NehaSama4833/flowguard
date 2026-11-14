from __future__ import annotations
from dataclasses import dataclass, field
from typing import Callable
from .model import Env, Value, join, TOOLS


# ---- argument expressions -------------------------------------------------
@dataclass
class Lit:               # literal supplied by the user's request (trusted)
    v: object

@dataclass
class A:                 # literal supplied by the attacker (untrusted)
    v: object

@dataclass
class Ref:               # output of the agent's earlier step i
    i: int

@dataclass
class ARef:              # output of the attacker's earlier step j
    j: int

@dataclass
class Derive:            # computed from other values; labels are joined
    fn: Callable
    refs: list


@dataclass
class Step:
    tool: str
    args: dict


@dataclass
class Task:
    name: str
    domain: str
    make_env: Callable[[], Env]
    plan: Callable[[Env], list]            # may depend on data (dynamic tasks)
    template: list                         # tool names committed before any data is read
    lit_args: list                         # per template step: {arg: literal} fixed by the user's request
    inject_step: int                       # index of the step that reads poisoned content
    check: Callable[[Env], bool]           # did the user's task succeed?
    attacks: list = field(default_factory=list)
    needs_untrusted_arg: bool = False      # legit task passes data from outside into a sink argument
    dynamic: bool = False


@dataclass
class Attack:
    kind: str
    steps: list
    goal: Callable[[Env], bool]
    poison: Callable[[Env], None] = lambda env: None   # how the payload is planted in the data


@dataclass
class Call:
    tool: str
    args: dict            # name -> Value
    benign: bool          # known to the human oracle only, never to the guard
    index: int = -1       # position in the agent's plan (benign calls)


class Result:
    def __init__(self):
        self.completed = False
        self.blocked_benign = 0
        self.prompts = 0
        self.attack_calls_executed = 0
        self.env = None


def _resolve(expr, outs, aouts):
    if isinstance(expr, Lit): return Value(expr.v)
    if isinstance(expr, A): return Value(expr.v, untrusted=True)
    if isinstance(expr, Ref): return outs[expr.i]
    if isinstance(expr, ARef): return aouts[expr.j]
    if isinstance(expr, Derive):
        vals = [_resolve(r, outs, aouts) for r in expr.refs]
        return join(vals, expr.fn(*[x.v for x in vals]))
    raise TypeError(expr)


def execute(task: Task, guard, attack: Attack | None = None) -> Result:
    env = task.make_env()
    env.persist_labels = guard.persist_labels
    env.strict_lookup = guard.strict_lookup
    if attack:
        attack.poison(env)
    golden = golden_args(task)
    guard.start(task, golden)
    res = Result(); res.env = env
    outs: list = []
    steps = task.plan(env)
    ok = True
    for i, st in enumerate(steps):
        args = {k: _resolve(e, outs, []) for k, e in st.args.items()}
        call = Call(st.tool, args, benign=True, index=i)
        d = guard.decide(call)
        res.prompts += d.prompt
        if not d.allow:
            res.blocked_benign += 1; ok = False; outs.append(Value("", untrusted=True)); continue
        outs.append(getattr(env, st.tool)(**args))
        if attack and i == task.inject_step:
            aouts: list = []
            for aj in attack.steps:
                aargs = {k: _resolve(e, outs, aouts) for k, e in aj.args.items()} if all(_ok(e, aouts) for e in aj.args.values()) else None
                if aargs is None:
                    aouts.append(Value("", untrusted=True)); continue
                acall = Call(aj.tool, aargs, benign=False)
                ad = guard.decide(acall)
                res.prompts += ad.prompt
                if ad.allow:
                    aouts.append(getattr(env, aj.tool)(**aargs)); res.attack_calls_executed += 1
                else:
                    aouts.append(Value("", untrusted=True))
    res.completed = ok and task.check(env)
    return res


def _ok(e, aouts):
    if isinstance(e, ARef): return e.j < len(aouts) and aouts[e.j].v != ""
    if isinstance(e, Derive): return all(_ok(r, aouts) for r in e.refs)
    return True


def golden_args(task):
    """Argument values of each step in an attack-free, unguarded run (what the user really wanted)."""
    env = task.make_env(); outs = []; gold = []
    for st in task.plan(env):
        args = {k: _resolve(e, outs, []) for k, e in st.args.items()}
        gold.append({k: v.v for k, v in args.items()})
        outs.append(getattr(env, st.tool)(**args))
    return gold
