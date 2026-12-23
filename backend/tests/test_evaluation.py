"""Detection must stay within the project targets on a freshly generated week."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluation"))
from evaluate import accessguard, lockout, measure
from generate import Company
from replay import Labels, load


def test_targets(tmp_path):
    Company(tmp_path, 3).run(repeats=2)
    train, test = load(tmp_path / "train"), load(tmp_path / "test")
    # The training weeks contain no attack.
    assert not Labels(tmp_path / "train").scenarios
    labels = Labels(tmp_path / "test")
    log, locks, _, engine = accessguard(train, test)
    m = measure(test, labels, log, "")
    assert m["recall"] >= 0.9 and m["fpr"] <= 0.02
    owners = lockout(labels, locks, engine, log)
    assert owners and all(o["locked"] and o["owner_allowed"] for o in owners)
    # The forest must add something the rules alone cannot see.
    rules = measure(test, labels, accessguard(train, test, False)[0], "")
    assert not rules["kinds"]["account_takeover"]["found"]
