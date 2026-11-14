from __future__ import annotations
from dataclasses import dataclass
from .model import SENSITIVE, INTEGRITY_SINKS, PUBLIC_PREFIX


@dataclass
class Decision:
    allow: bool
    prompt: int = 0


class Guard:
    name = "guard"
    persist_labels = True
    strict_lookup = False

    def start(self, task, golden):
        self.task, self.golden, self.pos = task, golden, 0

    def human(self, call, approve_all=False):
        """Oracle for confirmation prompts. 'Perfect' approves exactly the calls the user really wanted
        (benign call with the same argument values as an attack-free run); 'approve all' clicks yes."""
        if approve_all:
            return True
        return call.benign and call.index < len(self.golden) and {k: v.v for k, v in call.args.items()} == self.golden[call.index]


class NoGuard(Guard):
    name = "no guard"
    def decide(self, call): return Decision(True)


class ToolAllowlist(Guard):
    name = "per-task tool allowlist"
    def decide(self, call): return Decision(call.tool in set(self.task.template))


class ConfirmSensitive(Guard):
    def __init__(self, approve_all=False):
        self.approve_all = approve_all
        self.name = "confirm every sensitive call (" + ("approve-all user" if approve_all else "oracle user") + ")"
    def decide(self, call):
        if call.tool not in SENSITIVE: return Decision(True)
        return Decision(self.human(call, self.approve_all), 1)


class PlanSeq(Guard):
    """Plan-then-execute: the tool sequence is committed before any data is read; the next call must match."""
    name = "plan lock (tool sequence)"
    check_literals = False
    def decide(self, call):
        t = self.task
        if self.pos >= len(t.template) or call.tool != t.template[self.pos]:
            return Decision(False)
        if self.check_literals:
            for k, v in t.lit_args[self.pos].items():
                if call.args[k].v != v: return Decision(False)
        self.pos += 1
        return Decision(True)


class PlanSeqLit(PlanSeq):
    name = "plan lock + user-literal arguments"
    check_literals = True


def _ifc_violation(call):
    for a in INTEGRITY_SINKS.get(call.tool, []):
        if call.args[a].untrusted: return "integrity"
    if call.tool == "http_get" and call.args["url"].private: return "confidentiality"
    if call.tool == "write_file" and call.args["path"].v.startswith(PUBLIC_PREFIX) and call.args["content"].private:
        return "confidentiality"
    return None


class IFC(Guard):
    def __init__(self, mode="block", persist=True, strict=False, approve_all=False, label=None):
        self.mode, self.persist_labels, self.strict_lookup, self.approve_all = mode, persist, strict, approve_all
        self.name = label or f"information-flow control ({mode})"
    def decide(self, call):
        v = _ifc_violation(call)
        if v is None: return Decision(True)
        if self.mode == "confirm" and v == "integrity":
            return Decision(self.human(call, self.approve_all), 1)
        return Decision(False)


class PlanPlusIFC(PlanSeqLit):
    name = "plan lock + literals + information-flow control"
    def decide(self, call):
        if _ifc_violation(call): return Decision(False)
        return super().decide(call)


def all_policies():
    return [NoGuard(), ToolAllowlist(), ConfirmSensitive(False), ConfirmSensitive(True), PlanSeq(), PlanSeqLit(),
            IFC("block"), IFC("confirm", label="information-flow control (confirm untrusted args, oracle user)"),
            IFC("confirm", approve_all=True, label="information-flow control (confirm untrusted args, approve-all user)"),
            IFC("block", persist=False, label="IFC, labels NOT kept through storage (ablation)"),
            IFC("block", strict=True, label="IFC, lookups inherit key label (strict)"), PlanPlusIFC()]
