import base64
import gzip
import json
import os
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import publish_guarded_save as n2


class PublicationIntegration(unittest.TestCase):
    def setUp(self):
        self.contract = n2.manifest(10, 48358186104, "a" * 40, "b" * 32, 1800, "c" * 64)
        self.review = {"state": "approved", "user": {"id": n2.OWNER_ID, "login": n2.OWNER},
                       "environments": [{"id": n2.ENV_ID}],
                       "comment": n2.approval_text(self.contract)}

    def test_authenticated_reads_fail_closed_without_anonymous_retry(self):
        path = f"/repos/{n2.NOOR}"
        with patch.object(n2.urllib.request, "build_opener") as factory:
            with self.assertRaisesRegex(RuntimeError, "Missing authenticated"):
                n2.api(path, "")
            factory.assert_not_called()
            opener = factory.return_value
            opener.open.side_effect = urllib.error.HTTPError(n2.API + path, 403, "rate limit exceeded", {}, None)
            with self.assertRaises(urllib.error.HTTPError):
                n2.api(path, "fixture-read-token")
            opener.open.assert_called_once()
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-read-token")
            self.assertEqual(request.full_url, n2.API + path)
            self.assertEqual(request.get_method(), "GET")

    def test_pinned_patch_reads_pass_the_read_token_and_reject_drift(self):
        patch_bytes = b"fixture\n"
        archive = gzip.compress(patch_bytes, mtime=0)
        encoded = base64.b64encode(archive).decode()
        midpoint = len(encoded) // 2
        values = [
            {"id": cid, "issue_url": f"{n2.API}/repos/{n2.NOOR}/issues/303",
             "body": f"```base64\n{part}\n```"}
            for cid, part in zip(n2.PATCH_COMMENTS, (encoded[:midpoint], encoded[midpoint:]))
        ]
        with patch.object(n2, "ARCHIVE_SHA256", n2.digest(archive)), patch.object(n2, "PATCH_SHA256", n2.digest(patch_bytes)):
            with patch.object(n2, "api", side_effect=values) as read:
                self.assertEqual(n2.read_patch("fixture"), patch_bytes)
                self.assertEqual(read.call_count, 2)
            with patch.object(n2, "api", side_effect=[values[0], {**values[1], "id": 1}]):
                with self.assertRaisesRegex(RuntimeError, "comment identity"):
                    n2.read_patch("fixture")
            with patch.object(n2, "api", side_effect=[values[0], {**values[1], "body": "```base64\nAAAA\n```"}]):
                with self.assertRaisesRegex(RuntimeError, "Pinned archive changed"):
                    n2.read_patch("fixture")

    def test_owner_review_is_bound_to_exact_execution(self):
        n2.verify_approval(self.contract, [self.review], 100)
        for key, changed in (("run", 2), ("nonce", "a" * 32), ("object", "b" * 40),
                             ("ref", "refs/heads/main"), ("window_rule_id", 11)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                n2.verify_approval({**self.contract, key: changed}, [self.review], 100)
        for review in ({**self.review, "comment": ""},
                       {**self.review, "user": {"id": 12, "login": n2.BOT}},
                       {**self.review, "environments": [{"id": 9}]}):
            with self.assertRaises(RuntimeError):
                n2.verify_approval(self.contract, [review], 100)
        with self.assertRaises(RuntimeError):
            n2.verify_approval(self.contract, [self.review], 1800)

    def test_destination_or_source_drift_blocks_publication(self):
        n2.ensure_no_drift({n2.PRODUCT: n2.BASE})
        for refs in ({}, {n2.PRODUCT: "f" * 40}, {n2.PRODUCT: n2.BASE, n2.DEST: n2.OBJECT}):
            with self.assertRaises(RuntimeError):
                n2.ensure_no_drift(refs)

    def test_window_attestation_rejects_drift_without_admin_token(self):
        def rule(identifier, include, exclude, rule_type="creation"):
            return {"id": identifier, "enforcement": "active", "target": "branch",
                    "created_at": "2026-12-09T03:00:00.000+03:00",
                    "updated_at": "2026-12-09T03:00:00.000+03:00",
                    "conditions": {"ref_name": {"include": include, "exclude": exclude}},
                    "rules": [{"type": rule_type}]}

        guard = rule(n2.GUARD_ID, ["~ALL"], sorted(n2.GUARD_EXCLUSIONS | {n2.DEST}))
        window = rule(10, [n2.DEST], [])
        freeze, production = rule(28172272, ["~ALL"], [], "update"), rule(20030660, [n2.PRODUCT], [], "pull_request")
        rules = {x["id"]: n2.digest(n2.canonical({k: x[k] for k in n2.RULE_FIELDS}))
                 for x in (freeze, production)}

        with patch.object(n2, "PROTECTED_RULE_DIGESTS", rules):
            with patch.object(n2, "api", side_effect=(guard, window, freeze, production)):
                snapshot, deadline = n2.window_snapshot(10, "fixture")
            self.assertEqual(deadline, n2.rule_epoch("2026-12-09T00:00:00Z") + 3600)
            contract = {**self.contract, "window_rules_sha256": snapshot,
                        "expires_at": deadline}
            with patch.object(n2, "api", side_effect=(guard, window, freeze, production)):
                n2.verify_window(contract, "fixture", n2.PUBLISHER_APP_ID)
            with patch.object(n2, "api", side_effect=(guard, window, freeze, production)), self.assertRaisesRegex(RuntimeError, "original window lifetime"):
                n2.verify_window({**contract, "expires_at": deadline + 1}, "fixture", n2.PUBLISHER_APP_ID)
            broad = {"ref_name": {"include": ["refs/heads/pub/*"], "exclude": []}}
            variants = ({**window, "conditions": broad}, {**window, "bypass_actors": []},
                        {**window, "updated_at": "2026-12-09T00:00:01.000Z"})
            for variant in variants:
                with patch.object(n2, "api", side_effect=(guard, variant, freeze, production)), self.assertRaises(RuntimeError):
                    n2.verify_window(contract, "fixture", n2.PUBLISHER_APP_ID)
            with patch.object(n2, "api", side_effect=(guard, window, {**freeze, "rules": []}, production)), self.assertRaises(RuntimeError):
                n2.verify_window(contract, "fixture", n2.PUBLISHER_APP_ID)

    def test_pinned_hook_installer_invocation(self):
        repo = Path("/fixture")
        with patch.object(n2, "run") as execute:
            n2.install_policy(repo)
        installer = str(repo / n2.SCRIPT_PATH / "install-hook.sh")
        args, kwargs = execute.call_args_list[0]
        self.assertEqual(args, ([installer, "--from-commit", n2.BASE, "--confirm"], repo))
        self.assertEqual(kwargs["env"]["APPROVED_HOOK_SHA256"], n2.HOOK_SHA256)
        self.assertNotIn("PUBLISHER_TOKEN", kwargs["env"])
        self.assertEqual(execute.call_args_list[1].args, ([installer, "--check"], repo))

    def test_ruleset_timestamp_offsets(self):
        self.assertEqual(n2.rule_epoch("2026-12-09T11:44:40.819+03:00"),
                         n2.rule_epoch("2026-12-09T08:44:40.819Z"))
        for value in ("2026-12-09T08:44:40", "invalid"):
            with self.assertRaises(RuntimeError):
                n2.rule_epoch(value)

    def test_no_provisional_result_can_be_replayed_as_verified(self):
        exact = {"base": n2.BASE, "destination": n2.OBJECT}
        self.assertEqual(n2.classify(0, exact), "verified")
        for exit_code, refs in ((1, exact), (None, exact), (0, None),
                                (0, {"base": n2.BASE, "destination": None}),
                                (0, {"base": "f" * 40, "destination": n2.OBJECT})):
            self.assertEqual(n2.classify(exit_code, refs), "requires-reconciliation")

    def test_reservation_and_uncertain_outcome_persist_and_block_replay(self):
        original_env = n2.clean_env
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                n2, "clean_env", lambda: {**original_env(), "GIT_ALLOW_PROTOCOL": "file"}):
            root = Path(tmp)
            upstream = root / "remote.git"
            repo = root / "writer"
            n2.git(root, "init", "--quiet", "--bare", str(upstream))
            n2.git(root, "clone", "--quiet", str(upstream), str(repo))
            n2.git(repo, "config", "user.name", "Fixture")
            n2.git(repo, "config", "user.email", "fixture@example.invalid")
            n2.git(repo, "commit", "--quiet", "--allow-empty", "-m", "Ledger qualification")
            n2.git(repo, "push", "origin", "HEAD:refs/heads/main")
            base = n2.git(repo, "rev-parse", "HEAD").decode().strip()
            with patch.object(n2, "LEDGER_BASE", base):
                reservation = n2.append_record(repo, n2.RESERVATION,
                                               {"state": "reserved-outcome-unknown"}, n2.clean_env())
                n2.append_record(repo, n2.OUTCOME, {"state": "requires-reconciliation"}, n2.clean_env())
                with self.assertRaisesRegex(RuntimeError, "reconcile before any new attempt"):
                    n2.append_record(repo, n2.RESERVATION, {"replay": True}, n2.clean_env())
                self.assertEqual(n2.git(repo, "show", f"{reservation}:{n2.RESERVATION}"),
                                 b'{"state":"reserved-outcome-unknown"}\n')
                n2.git(repo, "rm", n2.RESERVATION)
                n2.git(repo, "commit", "--quiet", "-m", "Fixture history mutation")
                n2.git(repo, "push", "origin", "HEAD:refs/heads/main")
                with self.assertRaisesRegex(RuntimeError, "append-only"):
                    n2.ledger_ref(repo)


if __name__ == "__main__":
    unittest.main()
