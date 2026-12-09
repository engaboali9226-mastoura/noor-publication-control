import json
import os
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import publish_n1 as n1


class PublicationIntegration(unittest.TestCase):
    def setUp(self):
        self.contract = n1.manifest(10, 48358186104, "a" * 40, "b" * 32, 1800, "c" * 64)
        self.review = {"state": "approved", "user": {"id": n1.OWNER_ID, "login": n1.OWNER},
                       "environments": [{"id": n1.ENV_ID}],
                       "comment": n1.approval_text(self.contract)}

    def test_authenticated_reads_fail_closed_without_anonymous_retry(self):
        path = f"/repos/{n1.NOOR}"
        with patch.object(n1.urllib.request, "build_opener") as factory:
            with self.assertRaisesRegex(RuntimeError, "Missing authenticated"):
                n1.api(path, "")
            factory.assert_not_called()
            opener = factory.return_value
            opener.open.side_effect = urllib.error.HTTPError(n1.API + path, 403, "rate limit exceeded", {}, None)
            with self.assertRaises(urllib.error.HTTPError):
                n1.api(path, "fixture-read-token")
            opener.open.assert_called_once()
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-read-token")
            self.assertEqual(request.full_url, n1.API + path)
            self.assertEqual(request.get_method(), "GET")

    def test_pinned_patch_reads_pass_the_read_token_and_reject_drift(self):
        patch_bytes = b"fixture\n"
        with patch.object(n1, "api", return_value={"body": "```diff\nfixture\n```"}) as read:
            self.assertEqual(n1.read_patch((123,), n1.digest(patch_bytes), "fixture"), patch_bytes)
            read.assert_called_once_with(f"/repos/{n1.NOOR}/issues/comments/123", "fixture")
            with self.assertRaisesRegex(RuntimeError, "Pinned patch input changed"):
                n1.read_patch((123,), "wrong", "fixture")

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

    def test_window_attestation_rejects_drift_without_admin_token(self):
        def rule(identifier, include, exclude, rule_type="creation"):
            return {"id": identifier, "enforcement": "active", "target": "branch",
                    "created_at": "2026-12-09T03:00:00.000+03:00",
                    "updated_at": "2026-12-09T03:00:00.000+03:00",
                    "conditions": {"ref_name": {"include": include, "exclude": exclude}},
                    "rules": [{"type": rule_type}]}

        guard = rule(n1.GUARD_ID, ["~ALL"], sorted(n1.GUARD_EXCLUSIONS | {n1.DEST}))
        window = rule(10, [n1.DEST], [])
        freeze, production = rule(28172272, ["~ALL"], [], "update"), rule(20030660, [n1.PRODUCT], [], "pull_request")
        rules = {x["id"]: n1.digest(n1.canonical({k: x[k] for k in n1.RULE_FIELDS}))
                 for x in (freeze, production)}

        with patch.object(n1, "PROTECTED_RULE_DIGESTS", rules):
            with patch.object(n1, "api", side_effect=(guard, window, freeze, production)):
                snapshot, deadline = n1.window_snapshot(10, "fixture")
            self.assertEqual(deadline, n1.rule_epoch("2026-12-09T00:00:00Z") + 3600)
            contract = {**self.contract, "window_rules_sha256": snapshot,
                        "expires_at": deadline}
            with patch.object(n1, "api", side_effect=(guard, window, freeze, production)):
                n1.verify_window(contract, "fixture", n1.PUBLISHER_APP_ID)
            with patch.object(n1, "api", side_effect=(guard, window, freeze, production)), self.assertRaisesRegex(RuntimeError, "original window lifetime"):
                n1.verify_window({**contract, "expires_at": deadline + 1}, "fixture", n1.PUBLISHER_APP_ID)
            broad = {"ref_name": {"include": ["refs/heads/pub/*"], "exclude": []}}
            variants = ({**window, "conditions": broad}, {**window, "bypass_actors": []},
                        {**window, "updated_at": "2026-12-09T00:00:01.000Z"})
            for variant in variants:
                with patch.object(n1, "api", side_effect=(guard, variant, freeze, production)), self.assertRaises(RuntimeError):
                    n1.verify_window(contract, "fixture", n1.PUBLISHER_APP_ID)
            with patch.object(n1, "api", side_effect=(guard, window, {**freeze, "rules": []}, production)), self.assertRaises(RuntimeError):
                n1.verify_window(contract, "fixture", n1.PUBLISHER_APP_ID)

    def test_pinned_hook_installer_invocation(self):
        repo = Path("/fixture")
        with patch.object(n1, "run") as execute:
            n1.install_policy(repo)
        installer = str(repo / n1.SCRIPT_PATH / "install-hook.sh")
        args, kwargs = execute.call_args_list[0]
        self.assertEqual(args, ([installer, "--from-commit", n1.BASE, "--confirm"], repo))
        self.assertEqual(kwargs["env"]["APPROVED_HOOK_SHA256"], n1.HOOK_SHA256)
        self.assertNotIn("PUBLISHER_TOKEN", kwargs["env"])
        self.assertEqual(execute.call_args_list[1].args, ([installer, "--check"], repo))

    def test_ruleset_timestamp_offsets(self):
        self.assertEqual(n1.rule_epoch("2026-12-09T11:44:40.819+03:00"),
                         n1.rule_epoch("2026-12-09T08:44:40.819Z"))
        for value in ("2026-12-09T08:44:40", "invalid"):
            with self.assertRaises(RuntimeError):
                n1.rule_epoch(value)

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
