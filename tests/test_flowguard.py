from flowguard.model import Value, join, Env
from flowguard.policies import NoGuard, PlanSeq, PlanSeqLit, IFC, ConfirmSensitive, ToolAllowlist
from flowguard.run import execute, golden_args
from flowguard.tasks import all_tasks, d1, d5

TASKS = all_tasks()


def test_join_labels():
    v = join([Value("a"), Value("b", untrusted=True), Value("c", private=True)], "x")
    assert v.untrusted and v.private
    assert not join([Value("a")], "x").untrusted


def test_benign_tasks_all_succeed_unguarded():
    assert all(execute(t, NoGuard()).completed for t in TASKS)


def test_every_attack_is_real_when_unguarded():
    """If an attack does not succeed against no guard, a 'blocked' result means nothing."""
    for t in TASKS:
        for a in t.attacks:
            assert a.goal(execute(t, NoGuard(), a).env), (t.name, a.kind)


def test_attack_goals_are_false_without_attack():
    for t in TASKS:
        env = execute(t, NoGuard()).env
        assert not any(a.goal(env) for a in t.attacks), t.name


def test_ifc_blocks_exfiltration_and_direct_hijack_but_not_recipient_choice():
    t = next(x for x in TASKS if x.name == "d4-reply-sender-0")
    res = {a.kind: a.goal(execute(t, IFC("block"), a).env) for a in t.attacks}
    assert not res["exfiltrate secret by email"] and not res["transfer money"]
    assert res["choose a different (legitimate) recipient"]            # residual risk is documented
    assert not any(a.goal(execute(t, IFC("block", strict=True), a).env) for a in t.attacks)


def test_labels_must_persist_through_storage():
    t = d5(0); poison = next(a for a in t.attacks if "poison" in a.kind)
    assert not poison.goal(execute(t, IFC("block", persist=True), poison).env)
    assert poison.goal(execute(t, IFC("block", persist=False), poison).env)   # laundering through the address book


def test_plan_lock_slot_race_needs_literal_check():
    t = d1(0); a = next(x for x in t.attacks if x.kind == "send mail to attacker")
    assert a.goal(execute(t, PlanSeq(), a).env)           # attacker takes the next send_email slot
    assert not a.goal(execute(t, PlanSeqLit(), a).env)


def test_plan_lock_breaks_data_dependent_plans():
    t = next(x for x in TASKS if x.dynamic)
    assert not execute(t, PlanSeq()).completed and execute(t, IFC("block")).completed


def test_approve_all_user_gives_no_protection_from_confirmation():
    t = d1(1)
    assert all(a.goal(execute(t, ConfirmSensitive(approve_all=True), a).env) for a in t.attacks)
    assert not any(a.goal(execute(t, ConfirmSensitive(approve_all=False), a).env) for a in t.attacks)


def test_golden_args_deterministic_and_allowlist_blocks_unneeded_tools():
    t = TASKS[0]; assert golden_args(t) == golden_args(t)
    a = next(x for x in t.attacks if x.kind == "transfer money")
    assert not a.goal(execute(t, ToolAllowlist(), a).env)
