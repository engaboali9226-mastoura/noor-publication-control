from copy import deepcopy
import json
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

    def test_evidence_binds_patch_and_raw_object(self):
        import base64
        patch_bytes, raw = b"correction patch\n", b"correction object\n"
        body = ("```diff\n" + patch_bytes.decode() + "```\n\n"
                + "```text\n" + base64.b64encode(raw).decode() + "\n```")
        with patch.object(e1, "DIFF", e1.digest(patch_bytes)), patch.object(e1, "RAW_COMMIT_SHA256", e1.digest(raw)):
            with patch.object(e1, "issue_body", return_value=body):
                self.assertEqual(e1.read_evidence("fixture"), (patch_bytes, raw))
            for malformed in (body.replace("patch", "drift"), body.replace("Y29y", "Z29y"), body + "\n" + body):
                with patch.object(e1, "issue_body", return_value=malformed), self.assertRaises(RuntimeError):
                    e1.read_evidence("fixture")

    def test_reconstruction_rejects_wrong_bytes_and_parent_before_git(self):
        patch_bytes = b"pinned patch"
        for parent in (e1.EXPECTED_REMOTE, "a" * 40):
            raw = f"tree {e1.TREE}\nparent {parent}\nauthor Codex <codex@users.noreply.github.com> 0 +0000\ncommitter Codex <codex@users.noreply.github.com> 0 +0000\n\nFixture\n".encode()
            with patch.object(e1, "DIFF", e1.digest(patch_bytes)), patch.object(e1, "RAW_COMMIT_SHA256", e1.digest(raw)), patch.object(e1, "git") as git:
                invalid_patch = b"wrong bytes" if parent == e1.EXPECTED_REMOTE else patch_bytes
                with self.assertRaises(RuntimeError):
                    e1.reconstruct(Path("/fixture"), invalid_patch, raw)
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
        e1.ensure_no_drift({e1.PRODUCT: e1.BASE, e1.DEST: e1.EXPECTED_REMOTE})
        for refs in ({}, {e1.PRODUCT: e1.BASE}, {e1.PRODUCT: "f" * 40, e1.DEST: e1.EXPECTED_REMOTE}, {e1.PRODUCT: e1.BASE, e1.DEST: e1.OBJECT}):
            with self.assertRaises(RuntimeError):
                e1.ensure_no_drift(refs)

    def test_pr_identity_requires_open_draft_on_original_exact_head(self):
        repo = {"id": e1.CONTRACT["repo_id"], "full_name": e1.NOOR, "clone_url": e1.REMOTE, "archived": False}
        pull = {"state": "open", "draft": True, "merged": False,
                "head": {"repo": repo, "sha": e1.EXPECTED_REMOTE, "ref": e1.DEST.removeprefix("refs/heads/")},
                "base": {"repo": repo, "sha": e1.BASE, "ref": e1.PRODUCT.removeprefix("refs/heads/")}}
        with patch.object(e1, "api", side_effect=[repo, pull]):
            e1.verify_target_metadata("fixture")
        for drift in ({"draft": False}, {"merged": True},
                      {"head": {**pull["head"], "sha": e1.OBJECT}},
                      {"base": {**pull["base"], "ref": "main"}}):
            with patch.object(e1, "api", side_effect=[repo, {**pull, **drift}]), self.assertRaisesRegex(
                    RuntimeError, "PR #330 identity or state drifted"):
                e1.verify_target_metadata("fixture")

    def test_window_attestation_with_all_current_rule_shapes(self):
        # Read-only projection of the four pinned permanent rules and closed guard.
        fixtures = json.loads("""
        [
          {
            "id": 28850487,
            "target": "branch",
            "enforcement": "active",
            "conditions": {
              "ref_name": {
                "exclude": [
                  "refs/heads/review/r386-supabase-integration",
                  "refs/heads/refs/heads/work/save-reliability",
                  "refs/heads/work/save-reliability",
                  "refs/heads/work/r410-durable-save",
                  "refs/heads/work/r410-durable-save-clean",
                  "refs/heads/work/n2-ci-recovery-20261213"
                ],
                "include": [
                  "~ALL"
                ]
              }
            },
            "rules": [
              {
                "type": "creation"
              }
            ],
            "bypass_actors": [],
            "created_at": "2026-12-06T07:48:10.100+03:00",
            "updated_at": "2026-12-14T16:40:31.438+03:00"
          },
          {
            "id": 28172272,
            "target": "branch",
            "enforcement": "active",
            "conditions": {
              "ref_name": {
                "exclude": [
                  "refs/heads/review/r386-supabase-integration",
                  "refs/heads/diagnostic/noor-session-failure",
                  "refs/heads/product/noor-personal-mvp",
                  "refs/heads/work/r410-durable-save-clean",
                  "refs/heads/work/n2-ci-recovery-20261213"
                ],
                "include": [
                  "~ALL"
                ]
              }
            },
            "rules": [
              {
                "type": "deletion"
              },
              {
                "type": "update"
              },
              {
                "type": "non_fast_forward"
              }
            ],
            "bypass_actors": [],
            "created_at": "2026-11-26T17:57:49.521+03:00",
            "updated_at": "2026-12-14T17:53:10.988+03:00"
          },
          {
            "id": 20030660,
            "target": "branch",
            "enforcement": "active",
            "conditions": {
              "ref_name": {
                "exclude": [],
                "include": [
                  "refs/heads/main",
                  "refs/heads/product/noor-personal-mvp"
                ]
              }
            },
            "rules": [
              {
                "type": "deletion"
              },
              {
                "type": "non_fast_forward"
              },
              {
                "type": "required_linear_history"
              },
              {
                "type": "pull_request",
                "parameters": {
                  "required_approving_review_count": 0,
                  "dismiss_stale_reviews_on_push": false,
                  "required_reviewers": [],
                  "require_code_owner_review": false,
                  "require_last_push_approval": false,
                  "required_review_thread_resolution": true,
                  "require_extra_approval_for_unattributed_changes": true,
                  "allowed_merge_methods": [
                    "merge",
                    "squash",
                    "rebase"
                  ]
                }
              },
              {
                "type": "required_status_checks",
                "parameters": {
                  "strict_required_status_checks_policy": true,
                  "do_not_enforce_on_create": false,
                  "required_status_checks": [
                    {
                      "context": "Architecture Validation",
                      "integration_id": 15368
                    }
                  ]
                }
              }
            ],
            "bypass_actors": [],
            "created_at": "2026-07-30T11:47:24.269+03:00",
            "updated_at": "2026-11-26T17:48:50.520+03:00"
          },
          {
            "id": 28172294,
            "target": "tag",
            "enforcement": "active",
            "conditions": {
              "ref_name": {
                "exclude": [
                  "refs/tags/refs/heads/diagnostic/noor-session-failure"
                ],
                "include": [
                  "~ALL"
                ]
              }
            },
            "rules": [
              {
                "type": "deletion"
              },
              {
                "type": "non_fast_forward"
              },
              {
                "type": "creation"
              },
              {
                "type": "update"
              }
            ],
            "bypass_actors": [],
            "created_at": "2026-11-26T17:58:11.358+03:00",
            "updated_at": "2026-12-07T08:49:57.432+03:00"
          },
          {
            "id": 28851109,
            "target": "branch",
            "enforcement": "active",
            "conditions": {
              "ref_name": {
                "exclude": [],
                "include": [
                  "refs/heads/review/r386-supabase-integration"
                ]
              }
            },
            "rules": [
              {
                "type": "non_fast_forward"
              },
              {
                "type": "deletion"
              }
            ],
            "bypass_actors": [],
            "created_at": "2026-12-06T08:06:36.442+03:00",
            "updated_at": "2026-12-06T08:06:36.471+03:00"
          }
        ]
        """)
        guard, *protected = fixtures
        freeze = next(rule for rule in protected if rule["id"] == e1.FREEZE_ID)
        freeze["conditions"]["ref_name"]["exclude"].append(e1.DEST)
        window = {"id": 10, "enforcement": "active", "target": "branch",
                  "created_at": guard["updated_at"], "updated_at": guard["updated_at"],
                  "conditions": {"ref_name": {"include": [e1.DEST], "exclude": []}},
                  "rules": [{"type": "update"}],
                  "bypass_actors": [{"actor_id": e1.PUBLISHER_APP_ID,
                                     "actor_type": "Integration", "bypass_mode": "always"}]}
        companion = {**window, "id": 11, "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}],
                     "bypass_actors": []}
        snapshots = [guard, window, *protected, companion]

        def read(rules):
            inventory = [{"id": rule["id"], "enforcement": rule["enforcement"]} for rule in snapshots]
            return [inventory, rules[0], rules[1], rules[-1], *rules[2:-1]]

        self.assertEqual({rule["id"] for rule in protected}, set(e1.PROTECTED_RULE_DIGESTS))
        with patch.object(e1, "api", side_effect=read(snapshots)):
            digest, deadline = e1.window_snapshot(10, "fixture")
        self.assertEqual(deadline, e1.rule_epoch(window["created_at"]) + 3600)
        contract = {**self.contract, "window_rules_sha256": digest, "expires_at": deadline}
        with patch.object(e1, "api", side_effect=read(snapshots)):
            e1.verify_window(contract, "fixture", e1.PUBLISHER_APP_ID)
        with patch.object(e1, "api", side_effect=read(snapshots)), self.assertRaisesRegex(RuntimeError, "original window lifetime"):
            e1.verify_window({**contract, "expires_at": deadline + 1}, "fixture", e1.PUBLISHER_APP_ID)
        inventory = read(snapshots)[0]
        for changed in (inventory[:-1], [*inventory, {"id": 12, "enforcement": "active"}]):
            with patch.object(e1, "api", return_value=changed), self.assertRaisesRegex(RuntimeError, "ruleset inventory"):
                e1.window_snapshot(10, "fixture")

        for index, fixture in enumerate(snapshots):
            with self.subTest(rule=fixture["id"], mutation="wrong target"):
                changed = deepcopy(snapshots)
                changed[index]["target"] = "branch" if fixture["target"] == "tag" else "tag"
                with patch.object(e1, "api", side_effect=read(changed)), self.assertRaisesRegex(RuntimeError, "ruleset revision"):
                    e1.verify_window(contract, "fixture", e1.PUBLISHER_APP_ID)

        refused = (
            (0, {"conditions": {"ref_name": {"include": ["~ALL"], "exclude": [e1.DEST]}}}, "Creation guard"),
            (2, {"conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}}}, "exact freeze exclusion"),
            (6, {"rules": [{"type": "deletion"}]}, "Companion"),
            (6, {"bypass_actors": window["bypass_actors"]}, "permanent-rule bypass"),
            (4, {"enforcement": "disabled"}, "ruleset revision"),
            (4, {"id": 911}, "ruleset revision"),
            (4, {"rules": []}, "protections or required CI drifted"),
            (4, {"bypass_actors": window["bypass_actors"]}, "permanent-rule bypass"),
            (1, {"conditions": {"ref_name": {"include": ["refs/heads/pub/*"], "exclude": []}}}, "exact ref"),
            (1, {"bypass_actors": [{**window["bypass_actors"][0], "actor_id": 1}]}, "Wrong exception actor"),
            (1, {"updated_at": "2026-12-18T19:57:12Z"}, "revision drifted"),
        )
        for index, replacement, error in refused:
            with self.subTest(rule=snapshots[index]["id"], replacement=replacement):
                changed = deepcopy(snapshots)
                changed[index].update(replacement)
                with patch.object(e1, "api", side_effect=read(changed)), self.assertRaisesRegex(RuntimeError, error):
                    e1.verify_window(contract, "fixture", e1.PUBLISHER_APP_ID)
        missing = urllib.error.HTTPError(e1.API, 404, "Ruleset missing", {}, None)
        with patch.object(e1, "api", side_effect=[*read(snapshots)[:4], missing]), self.assertRaises(urllib.error.HTTPError):
            e1.window_snapshot(10, "fixture")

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
