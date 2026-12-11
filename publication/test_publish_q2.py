from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import publish_q2 as q2


class PublicationIntegration(unittest.TestCase):
    def setUp(self):
        self.contract = q2.manifest(10, 48358186104, "a" * 40, "b" * 32, 1800, "c" * 64)
        self.review = {"state": "approved", "user": {"id": q2.OWNER_ID, "login": q2.OWNER},
                       "environments": [{"id": q2.ENV_ID}],
                       "comment": q2.approval_text(self.contract)}

    def test_authenticated_reads_fail_closed_without_anonymous_retry(self):
        path = f"/repos/{q2.NOOR}"
        with patch.object(q2.urllib.request, "build_opener") as factory:
            with self.assertRaisesRegex(RuntimeError, "Missing authenticated"):
                q2.api(path, "")
            factory.assert_not_called()
            opener = factory.return_value
            opener.open.side_effect = urllib.error.HTTPError(q2.API + path, 403, "rate limit exceeded", {}, None)
            with self.assertRaises(urllib.error.HTTPError):
                q2.api(path, "fixture-read-token")
            opener.open.assert_called_once()
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-read-token")
            self.assertEqual(request.full_url, q2.API + path)
            self.assertEqual(request.get_method(), "GET")

    def test_evidence_requires_both_pinned_hashes_and_exact_comment(self):
        diff, raw = b"fixture diff\n", b"fixture commit\n"
        evidence = {
            "id": q2.EVIDENCE_COMMENT,
            "issue_url": f"{q2.API}/repos/{q2.NOOR}/issues/303",
            "body": "```\nfixture commit\n```\n\n````diff\nfixture diff\n````",
        }
        with patch.object(q2, "DIFF", q2.digest(diff)), patch.object(q2, "RAW_COMMIT_SHA256", q2.digest(raw)):
            with patch.object(q2, "api", return_value=evidence) as read:
                self.assertEqual(q2.read_evidence("fixture"), (diff, raw))
                read.assert_called_once_with(f"/repos/{q2.NOOR}/issues/comments/{q2.EVIDENCE_COMMENT}", "fixture")
            for change in (
                {"id": 123},
                {"body": evidence["body"].replace("fixture diff", "altered diff")},
                {"body": evidence["body"].replace("fixture commit", "altered commit")},
            ):
                with patch.object(q2, "api", return_value={**evidence, **change}), self.assertRaises(RuntimeError):
                    q2.read_evidence("fixture")

    def test_historical_window_rejected_before_any_ruleset_reads(self):
        for identifier in q2.HISTORICAL_WINDOWS:
            with self.subTest(identifier=identifier), patch.object(q2, "api") as read:
                with self.assertRaisesRegex(RuntimeError, "Historical publication window"):
                    q2.window_snapshot(identifier, "fixture")
                read.assert_not_called()

    def test_owner_review_is_bound_to_exact_execution(self):
        q2.verify_approval(self.contract, [self.review], 100)
        for key, changed in (("run", 2), ("nonce", "a" * 32), ("object", "b" * 40),
                             ("ref", "refs/heads/main"), ("window_rule_id", 11)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                q2.verify_approval({**self.contract, key: changed}, [self.review], 100)
        for review in ({**self.review, "comment": ""},
                       {**self.review, "user": {"id": 12, "login": q2.BOT}},
                       {**self.review, "environments": [{"id": 9}]}):
            with self.assertRaises(RuntimeError):
                q2.verify_approval(self.contract, [review], 100)
        with self.assertRaises(RuntimeError):
            q2.verify_approval(self.contract, [self.review], 1800)

    def test_destination_or_source_drift_blocks_publication(self):
        q2.ensure_no_drift({q2.PRODUCT: q2.BASE})
        for refs in ({}, {q2.PRODUCT: "f" * 40}, {q2.PRODUCT: q2.BASE, q2.DEST: q2.OBJECT}):
            with self.assertRaises(RuntimeError):
                q2.ensure_no_drift(refs)

    def test_window_attestation_rejects_drift_without_admin_token(self):
        def rule(identifier, include, exclude, rule_type="creation"):
            return {"id": identifier, "enforcement": "active", "target": "branch",
                    "created_at": "2026-12-09T03:00:00.000+03:00",
                    "updated_at": "2026-12-09T03:00:00.000+03:00",
                    "conditions": {"ref_name": {"include": include, "exclude": exclude}},
                    "rules": [{"type": rule_type}]}

        guard = rule(q2.GUARD_ID, ["~ALL"], sorted(q2.GUARD_EXCLUSIONS | {q2.DEST}))
        window = rule(10, [q2.DEST], [])
        freeze, production = rule(28172272, ["~ALL"], [], "update"), rule(20030660, [q2.PRODUCT], [], "pull_request")
        rules = {x["id"]: q2.digest(q2.canonical({k: x[k] for k in q2.RULE_FIELDS}))
                 for x in (freeze, production)}

        with patch.object(q2, "PROTECTED_RULE_DIGESTS", rules):
            with patch.object(q2, "api", side_effect=(guard, window, freeze, production)):
                snapshot, deadline = q2.window_snapshot(10, "fixture")
            self.assertEqual(deadline, q2.rule_epoch("2026-12-09T00:00:00Z") + 3600)
            contract = {**self.contract, "window_rules_sha256": snapshot,
                        "expires_at": deadline}
            with patch.object(q2, "api", side_effect=(guard, window, freeze, production)):
                q2.verify_window(contract, "fixture", q2.PUBLISHER_APP_ID)
            with patch.object(q2, "api", side_effect=(guard, window, freeze, production)), self.assertRaisesRegex(RuntimeError, "original window lifetime"):
                q2.verify_window({**contract, "expires_at": deadline + 1}, "fixture", q2.PUBLISHER_APP_ID)
            broad = {"ref_name": {"include": ["refs/heads/pub/*"], "exclude": []}}
            variants = ({**window, "conditions": broad}, {**window, "bypass_actors": []},
                        {**window, "updated_at": "2026-12-09T00:00:01.000Z"})
            for variant in variants:
                with patch.object(q2, "api", side_effect=(guard, variant, freeze, production)), self.assertRaises(RuntimeError):
                    q2.verify_window(contract, "fixture", q2.PUBLISHER_APP_ID)
            with patch.object(q2, "api", side_effect=(guard, window, {**freeze, "rules": []}, production)), self.assertRaises(RuntimeError):
                q2.verify_window(contract, "fixture", q2.PUBLISHER_APP_ID)

    def test_pinned_hook_installer_invocation(self):
        repo = Path("/fixture")
        with patch.object(q2, "run") as execute:
            q2.install_policy(repo)
        installer = str(repo / q2.SCRIPT_PATH / "install-hook.sh")
        args, kwargs = execute.call_args_list[0]
        self.assertEqual(args, ([installer, "--from-commit", q2.BASE, "--confirm"], repo))
        self.assertEqual(kwargs["env"]["APPROVED_HOOK_SHA256"], q2.HOOK_SHA256)
        self.assertNotIn("PUBLISHER_TOKEN", kwargs["env"])
        self.assertEqual(execute.call_args_list[1].args, ([installer, "--check"], repo))

    def test_ruleset_timestamp_offsets(self):
        self.assertEqual(q2.rule_epoch("2026-12-09T11:44:40.819+03:00"),
                         q2.rule_epoch("2026-12-09T08:44:40.819Z"))
        for value in ("2026-12-09T08:44:40", "invalid"):
            with self.assertRaises(RuntimeError):
                q2.rule_epoch(value)

    def test_no_provisional_result_can_be_replayed_as_verified(self):
        exact = {"base": q2.BASE, "destination": q2.OBJECT}
        self.assertEqual(q2.classify(0, exact), "verified")
        for exit_code, refs in ((1, exact), (None, exact), (0, None),
                                (0, {"base": q2.BASE, "destination": None}),
                                (0, {"base": "f" * 40, "destination": q2.OBJECT})):
            self.assertEqual(q2.classify(exit_code, refs), "requires-reconciliation")

    def test_reservation_and_uncertain_outcome_persist_and_block_replay(self):
        original_env = q2.clean_env
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                q2, "clean_env", lambda: {**original_env(), "GIT_ALLOW_PROTOCOL": "file"}):
            root = Path(tmp)
            upstream = root / "remote.git"
            repo = root / "writer"
            q2.git(root, "init", "--quiet", "--bare", str(upstream))
            q2.git(root, "clone", "--quiet", str(upstream), str(repo))
            q2.git(repo, "config", "user.name", "Fixture")
            q2.git(repo, "config", "user.email", "fixture@example.invalid")
            q2.git(repo, "commit", "--quiet", "--allow-empty", "-m", "Ledger qualification")
            q2.git(repo, "push", "origin", "HEAD:refs/heads/main")
            base = q2.git(repo, "rev-parse", "HEAD").decode().strip()
            with patch.object(q2, "LEDGER_BASE", base):
                reservation = q2.append_record(repo, q2.RESERVATION,
                                               {"state": "reserved-outcome-unknown"}, q2.clean_env())
                q2.append_record(repo, q2.OUTCOME, {"state": "requires-reconciliation", "reservation_commit": reservation}, q2.clean_env())
                with self.assertRaisesRegex(RuntimeError, "reconcile before any new attempt"):
                    q2.append_record(repo, q2.RESERVATION, {"replay": True}, q2.clean_env())
                self.assertEqual(q2.git(repo, "show", f"{reservation}:{q2.RESERVATION}"),
                                 b'{"state":"reserved-outcome-unknown"}\n')
                q2.git(repo, "rm", q2.RESERVATION)
                q2.git(repo, "commit", "--quiet", "-m", "Fixture history mutation")
                q2.git(repo, "push", "origin", "HEAD:refs/heads/main")
                with self.assertRaisesRegex(RuntimeError, "append-only"):
                    q2.ledger_ref(repo)


if __name__ == "__main__":
    unittest.main()
