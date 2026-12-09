import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import publish_n1 as n1


class PublicationIntegration(unittest.TestCase):
    def setUp(self):
        self.contract = n1.manifest(10, 48358186104, "a" * 40, "b" * 32, 1800)
        self.review = {"state": "approved", "user": {"id": n1.OWNER_ID, "login": n1.OWNER},
                       "environments": [{"id": n1.ENV_ID}],
                       "comment": n1.approval_text(self.contract)}

    def test_owner_review_is_bound_to_exact_execution(self):
        n1.verify_approval(self.contract, [self.review], 100)
        for key, changed in (("run", 2), ("nonce", "a" * 32), ("object", "b" * 40),
                             ("ref", "refs/heads/main"), ("window_rule_id", 11)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                n1.verify_approval({**self.contract, key: changed}, [self.review], 100)
        for review in ({**self.review, "comment": ""},
                       {**self.review, "user": {"id": 12, "login": n1.BOT}},
                       {**self.review, "environments": [{"id": 9}]}):
            with self.assertRaises(RuntimeError):
                n1.verify_approval(self.contract, [review], 100)
        with self.assertRaises(RuntimeError):
            n1.verify_approval(self.contract, [self.review], 1800)

    def test_destination_or_source_drift_blocks_publication(self):
        n1.ensure_no_drift({n1.PRODUCT: n1.BASE})
        for refs in ({}, {n1.PRODUCT: "f" * 40}, {n1.PRODUCT: n1.BASE, n1.DEST: n1.OBJECT}):
            with self.assertRaises(RuntimeError):
                n1.ensure_no_drift(refs)

    def test_window_rejects_widened_rule_or_different_actor(self):
        guard = {"enforcement": "active", "target": "branch",
                 "conditions": {"ref_name": {"include": ["~ALL"], "exclude": [n1.DEST]}},
                 "rules": [{"type": "creation"}]}
        window = {"enforcement": "active", "target": "branch",
                  "conditions": {"ref_name": {"include": [n1.DEST], "exclude": []}},
                  "rules": [{"type": "creation"}],
                  "bypass_actors": [{"actor_id": 77, "actor_type": "Integration", "bypass_mode": "always"}]}
        with patch.object(n1, "api", side_effect=(guard, window)):
            n1.verify_window(self.contract, "fixture", 77)
        broad = {"ref_name": {"include": ["refs/heads/pub/*"], "exclude": []}}
        for variant in ({**window, "conditions": broad}, {**window, "bypass_actors": []}):
            with patch.object(n1, "api", side_effect=(guard, variant)), self.assertRaises(RuntimeError):
                n1.verify_window(self.contract, "fixture", 77)

    def test_no_provisional_result_can_be_replayed_as_verified(self):
        exact = {"base": n1.BASE, "destination": n1.OBJECT}
        self.assertEqual(n1.classify(0, exact), "verified")
        for exit_code, refs in ((1, exact), (None, exact), (0, None),
                                (0, {"base": n1.BASE, "destination": None}),
                                (0, {"base": "f" * 40, "destination": n1.OBJECT})):
            self.assertEqual(n1.classify(exit_code, refs), "requires-reconciliation")

    def test_reservation_and_uncertain_outcome_persist_and_block_replay(self):
        original_env = n1.clean_env
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                n1, "clean_env", lambda: {**original_env(), "GIT_ALLOW_PROTOCOL": "file"}):
            root = Path(tmp)
            upstream = root / "remote.git"
            repo = root / "writer"
            n1.git(root, "init", "--quiet", "--bare", str(upstream))
            n1.git(root, "clone", "--quiet", str(upstream), str(repo))
            n1.git(repo, "config", "user.name", "Fixture")
            n1.git(repo, "config", "user.email", "fixture@example.invalid")
            n1.git(repo, "commit", "--quiet", "--allow-empty", "-m", "Ledger qualification")
            n1.git(repo, "push", "origin", "HEAD:refs/heads/main")
            base = n1.git(repo, "rev-parse", "HEAD").decode().strip()
            with patch.object(n1, "LEDGER_BASE", base):
                reservation = n1.append_record(repo, n1.RESERVATION,
                                               {"state": "reserved-outcome-unknown"}, n1.clean_env())
                n1.append_record(repo, n1.OUTCOME, {"state": "requires-reconciliation"}, n1.clean_env())
                with self.assertRaisesRegex(RuntimeError, "reconcile before any new attempt"):
                    n1.append_record(repo, n1.RESERVATION, {"replay": True}, n1.clean_env())
                self.assertEqual(n1.git(repo, "show", f"{reservation}:{n1.RESERVATION}"),
                                 b'{"state":"reserved-outcome-unknown"}\n')
                n1.git(repo, "rm", n1.RESERVATION)
                n1.git(repo, "commit", "--quiet", "-m", "Fixture history mutation")
                n1.git(repo, "push", "origin", "HEAD:refs/heads/main")
                with self.assertRaisesRegex(RuntimeError, "append-only"):
                    n1.ledger_ref(repo)


if __name__ == "__main__":
    unittest.main()
