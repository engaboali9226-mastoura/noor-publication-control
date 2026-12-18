import os
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import publish_e1 as e1


class PublicationIntegration(unittest.TestCase):
    def setUp(self):
        self.contract = e1.manifest(10, 48358186104, "a" * 40, "b" * 32, 1800, "c" * 64)
        self.review = {"state": "approved", "user": {"id": e1.OWNER_ID, "login": e1.OWNER},
                       "environments": [{"id": e1.ENV_ID}],
                       "comment": e1.approval_text(self.contract)}

    def test_context_requires_exact_dispatcher_ref_and_first_attempt(self):
        expected = dict(GITHUB_REPOSITORY=e1.CONTROL, GITHUB_REF="refs/heads/main",
                        GITHUB_ACTOR=e1.BOT, GITHUB_TRIGGERING_ACTOR=e1.BOT,
                        GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID="10", GITHUB_SHA="a"*40)
        with patch.dict(os.environ,expected,clear=True):
            self.assertEqual(e1.context(),(10,"a"*40))
        for key, bad in (("GITHUB_ACTOR",e1.OWNER),("GITHUB_TRIGGERING_ACTOR",e1.OWNER),
                         ("GITHUB_REF",e1.DEST),("GITHUB_RUN_ATTEMPT","2")):
            with patch.dict(os.environ,{**expected,key:bad},clear=True), self.assertRaises(RuntimeError):
                e1.context()

    def test_control_main_drift_blocks_closed_window_before_any_git(self):
        with patch.object(e1,"api",return_value={"commit":{"sha":"9"*40}}), patch.object(e1,"git") as git:
            with self.assertRaisesRegex(RuntimeError,"Control main moved"):
                e1.qualify_closed_window("fixture")
            git.assert_not_called()

    def test_authenticated_reads_fail_closed_without_anonymous_retry(self):
        path = f"/repos/{e1.NOOR}"
        with patch.object(e1.urllib.request, "build_opener") as factory:
            with self.assertRaisesRegex(RuntimeError, "Missing authenticated"):
                e1.api(path, "")
            factory.assert_not_called()
            opener = factory.return_value
            opener.open.side_effect = urllib.error.HTTPError(e1.API + path, 403, "rate limit exceeded", {}, None)
            with self.assertRaises(urllib.error.HTTPError):
                e1.api(path, "fixture-read-token")
            opener.open.assert_called_once()
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-read-token")
            self.assertEqual(request.full_url, e1.API + path)
            self.assertEqual(request.get_method(), "GET")

    def test_evidence_binds_each_patch_and_raw_object(self):
        import base64
        patches = (b"first patch\n", b"second patch\n")
        raws = (b"first raw\n", b"second raw\n")
        steps = tuple((*step[:3], e1.digest(patches[i]), e1.digest(raws[i]), (100+i,))
                      for i, step in enumerate(e1.STEPS))
        bodies = {e1.EVIDENCE_COMMENT: "\n".join(
            "```text\n" + base64.b64encode(raw).decode() + "\n```" for raw in raws)}
        bodies.update({100+i: "```diff\n"+patch.decode()+"```" for i,patch in enumerate(patches)})
        with patch.object(e1,"STEPS",steps), patch.object(e1,"issue_body",side_effect=lambda key,_:bodies[key]):
            self.assertEqual(e1.read_evidence("fixture"),
                             [(*step[:3],patch,raw) for step,patch,raw in zip(steps,patches,raws)])
            for key in (100,101,e1.EVIDENCE_COMMENT):
                original=bodies[key]
                bodies[key]=original.replace("patch","drift") if key<102 else original.replace("Zm", "Ym", 1)
                with self.assertRaises((RuntimeError,ValueError)):
                    e1.read_evidence("fixture")
                bodies[key]=original

    def test_reconstruction_rejects_wrong_object_tree_parent_and_patch_before_git(self):
        pinned=e1.STEPS[0]
        for index in range(5):
            row=[*pinned[:3],b"untrusted patch",b"untrusted raw"]
            row[index]="wrong" if index<3 else b"wrong"
            with patch.object(e1,"git") as git, self.assertRaises(RuntimeError):
                e1.reconstruct(Path("/fixture"),[row,row])
            git.assert_not_called()

    def test_historical_window_rejected_before_any_ruleset_reads(self):
        for identifier in e1.HISTORICAL_WINDOWS:
            with self.subTest(identifier=identifier), patch.object(e1, "api") as read:
                with self.assertRaisesRegex(RuntimeError, "Historical publication window"):
                    e1.window_snapshot(identifier, "fixture")
                read.assert_not_called()

    def test_owner_review_is_bound_to_exact_execution(self):
        e1.verify_approval(self.contract, [self.review], 100)
        for key, changed in (("run", 2), ("nonce", "a" * 32), ("object", "b" * 40),
                             ("ref", "refs/heads/main"), ("control_sha", "b"*40), ("window_rule_id", 11)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                e1.verify_approval({**self.contract, key: changed}, [self.review], 100)
        for review in ({**self.review, "comment": ""},
                       {**self.review, "user": {"id": 12, "login": e1.BOT}},
                       {**self.review, "environments": [{"id": 9}]}):
            with self.assertRaises(RuntimeError):
                e1.verify_approval(self.contract, [review], 100)
        with self.assertRaises(RuntimeError):
            e1.verify_approval(self.contract, [self.review], 1800)

    def test_destination_or_source_drift_blocks_publication(self):
        e1.ensure_no_drift({e1.PRODUCT: e1.BASE})
        for refs in ({}, {e1.PRODUCT: "f" * 40}, {e1.PRODUCT: e1.BASE, e1.DEST: e1.OBJECT}):
            with self.assertRaises(RuntimeError):
                e1.ensure_no_drift(refs)

    def test_window_attestation_rejects_drift_without_admin_token(self):
        def rule(identifier, include, exclude, rule_type="creation"):
            return {"id": identifier, "enforcement": "active", "target": "branch",
                    "created_at": "2026-12-09T03:00:00.000+03:00",
                    "updated_at": "2026-12-09T03:00:00.000+03:00",
                    "conditions": {"ref_name": {"include": include, "exclude": exclude}},
                    "rules": [{"type": rule_type}]}

        guard = rule(e1.GUARD_ID, ["~ALL"], sorted(e1.GUARD_EXCLUSIONS | {e1.DEST}))
        window = rule(10, [e1.DEST], [])
        freeze, production = rule(28172272, ["~ALL"], [], "update"), rule(20030660, [e1.PRODUCT], [], "pull_request")
        rules = {x["id"]: e1.digest(e1.canonical({k: x[k] for k in e1.RULE_FIELDS}))
                 for x in (freeze, production)}

        with patch.object(e1, "PROTECTED_RULE_DIGESTS", rules):
            with patch.object(e1, "api", side_effect=(guard, window, freeze, production)):
                snapshot, deadline = e1.window_snapshot(10, "fixture")
            self.assertEqual(deadline, e1.rule_epoch("2026-12-09T00:00:00Z") + 3600)
            contract = {**self.contract, "window_rules_sha256": snapshot,
                        "expires_at": deadline}
            with patch.object(e1, "api", side_effect=(guard, window, freeze, production)):
                e1.verify_window(contract, "fixture", e1.PUBLISHER_APP_ID)
            with patch.object(e1, "api", side_effect=(guard, window, freeze, production)), self.assertRaisesRegex(RuntimeError, "original window lifetime"):
                e1.verify_window({**contract, "expires_at": deadline + 1}, "fixture", e1.PUBLISHER_APP_ID)
            broad = {"ref_name": {"include": ["refs/heads/pub/*"], "exclude": []}}
            variants = ({**window, "conditions": broad}, {**window, "bypass_actors": []},
                        {**window, "updated_at": "2026-12-09T00:00:01.000Z"})
            for variant in variants:
                with patch.object(e1, "api", side_effect=(guard, variant, freeze, production)), self.assertRaises(RuntimeError):
                    e1.verify_window(contract, "fixture", e1.PUBLISHER_APP_ID)
            with patch.object(e1, "api", side_effect=(guard, window, {**freeze, "rules": []}, production)), self.assertRaises(RuntimeError):
                e1.verify_window(contract, "fixture", e1.PUBLISHER_APP_ID)

    def test_pinned_hook_installer_invocation(self):
        repo = Path("/fixture")
        with patch.object(e1, "run") as execute:
            e1.install_policy(repo)
        installer = str(repo / e1.SCRIPT_PATH / "install-hook.sh")
        args, kwargs = execute.call_args_list[0]
        self.assertEqual(args, ([installer, "--from-commit", e1.BASE, "--confirm"], repo))
        self.assertEqual(kwargs["env"]["APPROVED_HOOK_SHA256"], e1.HOOK_SHA256)
        self.assertNotIn("PUBLISHER_TOKEN", kwargs["env"])
        self.assertEqual(execute.call_args_list[1].args, ([installer, "--check"], repo))

    def test_ruleset_timestamp_offsets(self):
        self.assertEqual(e1.rule_epoch("2026-12-09T11:44:40.819+03:00"),
                         e1.rule_epoch("2026-12-09T08:44:40.819Z"))
        for value in ("2026-12-09T08:44:40", "invalid"):
            with self.assertRaises(RuntimeError):
                e1.rule_epoch(value)

    def test_no_provisional_result_can_be_replayed_as_verified(self):
        exact = {"base": e1.BASE, "destination": e1.OBJECT}
        self.assertEqual(e1.classify(0, exact), "verified")
        for exit_code, refs in ((1, exact), (None, exact), (0, None),
                                (0, {"base": e1.BASE, "destination": None}),
                                (0, {"base": "f" * 40, "destination": e1.OBJECT})):
            self.assertEqual(e1.classify(exit_code, refs), "requires-reconciliation")

    def test_reservation_and_uncertain_outcome_persist_and_block_replay(self):
        original_env = e1.clean_env
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                e1, "clean_env", lambda: {**original_env(), "GIT_ALLOW_PROTOCOL": "file"}):
            root = Path(tmp)
            upstream = root / "remote.git"
            repo = root / "writer"
            e1.git(root, "init", "--quiet", "--bare", str(upstream))
            e1.git(root, "clone", "--quiet", str(upstream), str(repo))
            e1.git(repo, "config", "user.name", "Fixture")
            e1.git(repo, "config", "user.email", "fixture@example.invalid")
            e1.git(repo, "commit", "--quiet", "--allow-empty", "-m", "Ledger qualification")
            e1.git(repo, "push", "origin", "HEAD:refs/heads/main")
            base = e1.git(repo, "rev-parse", "HEAD").decode().strip()
            with patch.object(e1, "LEDGER_BASE", base):
                reservation = e1.append_record(repo, e1.RESERVATION,
                                               {"state": "reserved-outcome-unknown"}, e1.clean_env())
                e1.append_record(repo, e1.OUTCOME, {"state": "requires-reconciliation", "reservation_commit": reservation}, e1.clean_env())
                with self.assertRaisesRegex(RuntimeError, "reconcile before any new attempt"):
                    e1.append_record(repo, e1.RESERVATION, {"replay": True}, e1.clean_env())
                self.assertEqual(e1.git(repo, "show", f"{reservation}:{e1.RESERVATION}"),
                                 b'{"state":"reserved-outcome-unknown"}\n')
                e1.git(repo, "rm", e1.RESERVATION)
                e1.git(repo, "commit", "--quiet", "-m", "Fixture history mutation")
                e1.git(repo, "push", "origin", "HEAD:refs/heads/main")
                with self.assertRaisesRegex(RuntimeError, "append-only"):
                    e1.ledger_ref(repo)


if __name__ == "__main__":
    unittest.main()
