"""Targeted offline G1-CLOUD-R3 controls. No credentials, network, Docker or SQL."""
import copy
from contextlib import ExitStack, redirect_stdout
import hashlib
import io
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import publish_g1_cloud_r3 as p


def record(cid, body, owner=True):
    return {"id": cid, "issue_url": f"{p.API}/repos/{p.NOOR}/issues/326",
            "user": {"id": p.OWNER_ID if owner else 999, "login": p.OWNER},
            "author_association": "OWNER", "body": body}


class Controls(unittest.TestCase):
    def test_exact_candidate_and_separate_required_authorities(self):
        self.assertEqual(p.DEST, "refs/heads/pub/" + p.OBJECT[:12])
        self.assertEqual(len(p.FILES), 7)
        self.assertEqual(p.CONTRACT["image"], p.LAB_IMAGE)
        self.assertEqual(p.CONTRACT["ledger_key"], p.KEY)
        self.assertEqual(p.KEY, f"g1-cloud-r3-{p.OBJECT[:12]}.json")
        self.assertEqual(p.PUBLISHER_PERMISSIONS, {"contents": "write", "workflows": "write"})
        self.assertEqual(p.CONTRACT["cloud_workflow_sha256"], p.FILES[".github/workflows/noor-g1-cloud-one-shot.yml"][2])
        self.assertIn("execution_authority_sha256", p.CONTRACT)
        self.assertNotEqual(p.RESERVATION, p.OUTCOME)

    def test_unset_one_or_both_pins_fail_before_api_or_app_tokens(self):
        for w, e in [(0, 0), (100, 0), (0, 101)]:
            with self.subTest(w=w,e=e), patch.multiple(p, WORKFLOW_AUTHORITY_COMMENT=w,
                WORKFLOW_AUTHORITY_SHA256="a"*64, EXECUTION_AUTHORITY_COMMENT=e,
                EXECUTION_AUTHORITY_SHA256="b"*64), patch.object(p, "api") as api:
                with self.assertRaises(RuntimeError):
                    p.verify_authorities("synthetic")
                api.assert_not_called()

    def test_unset_authority_blocks_live_modes(self):
        for mode in ("permission-preflight", "prepare", "authorize", "publish"):
            with self.subTest(mode=mode), patch.object(p.sys, "argv", ["publisher", mode]), patch.multiple(p,
                WORKFLOW_AUTHORITY_COMMENT=0, WORKFLOW_AUTHORITY_SHA256="", EXECUTION_AUTHORITY_COMMENT=0, EXECUTION_AUTHORITY_SHA256=""), patch.object(p,"api") as api, patch.object(p,"run") as run:
                with self.assertRaises(RuntimeError):
                    p.main()
                api.assert_not_called()
                run.assert_not_called()

    def test_exact_authority_records_and_tampering(self):
        permission = {"state":"APPROVED_WORKFLOWS_WRITE_VERIFIED","app_id":p.PUBLISHER_APP_ID,
            "installation_id":p.PUBLISHER_INSTALLATION_ID,"target":p.NOOR,"candidate":p.OBJECT,
            "permissions":p.PUBLISHER_PERMISSIONS,"repository_scope":[p.NOOR]}
        execution = {"state":"APPROVED_EXACT_PUBLICATION_AND_SEPARATE_ONE_SHOT_CI","target":p.NOOR,
            "candidate":p.OBJECT,"tree":p.TREE,"destination":p.DEST,
            "workflow_sha256":p.FILES[".github/workflows/noor-g1-cloud-one-shot.yml"][2],
            "publisher_app_id":p.PUBLISHER_APP_ID,"publication_attempts":1,"ci_attempts":1,
            "image":p.LAB_IMAGE,
            "public_synthetic_logs":True,"ephemeral_lab":True,"qualify_reviewer_in_preflight":True,"production_and_when":False}
        def body(value): return "```json\n"+json.dumps(value)+"\n```\n"
        for fault in ("none","old_permission","old_execution","image_manifest","image_config","buildkit","apk_sha256","extra_run","wrong_owner","changed_body","absent_ci"):
            a,b = body(permission),body(execution)
            previous = "f047d0e02ca583a8d59c5ed00644c80dc8f81795"
            if fault=="old_permission": a=body({**permission,"candidate":previous})
            if fault=="old_execution": b=body({**execution,"candidate":previous,"destination":"refs/heads/pub/f047d0e02ca5"})
            image_field = fault.removeprefix("image_")
            if image_field in ("manifest", "config", "buildkit", "apk_sha256"):
                b=body({**execution,"image":{**p.LAB_IMAGE,image_field:"incorrect"}})
            if fault=="extra_run": b=body({**execution,"ci_attempts":2})
            if fault=="absent_ci": b=body({k:v for k,v in execution.items() if k!="ci_attempts"})
            exec_record=record(102,b,owner=fault!="wrong_owner")
            sha = p.digest(b.encode())
            if fault=="changed_body": exec_record["body"]+="changed"
            values={101:record(101,a),102:exec_record}
            with self.subTest(fault=fault),patch.multiple(p,WORKFLOW_AUTHORITY_COMMENT=101,WORKFLOW_AUTHORITY_SHA256=p.digest(a.encode()),
                EXECUTION_AUTHORITY_COMMENT=102,EXECUTION_AUTHORITY_SHA256=sha), patch.object(p,"api",side_effect=lambda path,token:values[int(path.rsplit("/",1)[1])]):
                if fault=="none": p.verify_authorities("synthetic")
                else:
                    with self.assertRaises(RuntimeError): p.verify_authorities("synthetic")

    def test_exact_evidence_fences_and_hashes(self):
        code='print("four ticks: ```` remain inside the code")\n'
        raw="tree synthetic\nparent synthetic\n\nfixture\n"
        content="````python\n"+code+"````\n"
        raw_content="```text\n"+raw+"```\n"
        files={"demo.py":(42,"python",p.digest(code.encode()),"unused")}
        for fault in ("none", "file", "raw"):
            records={42:record(42,content),43:record(43,raw_content)}
            if fault=="file":
                records[42]["body"]=content.replace("remain","change")
            if fault=="raw":
                records[43]["body"]=raw_content.replace("fixture","changed")
            with self.subTest(fault=fault),patch.multiple(p,FILES=files,EVIDENCE_COMMENT=43,
                RAW_COMMIT_SHA256=p.digest(raw.encode())),patch.object(
                p,"api",side_effect=lambda path,token:records[int(path.rsplit("/",1)[1])]):
                if fault=="none":
                    self.assertEqual(p.read_evidence("synthetic"),({"demo.py":code.encode()},raw.encode()))
                else:
                    with self.assertRaises(RuntimeError): p.read_evidence("synthetic")

    def test_prior_r3_windows_cannot_be_reused(self):
        for old_window in (30141404, 30141861, 30142349, 30218123):
            with self.subTest(window=old_window), self.assertRaisesRegex(RuntimeError, "Historical publication"):
                p.manifest(old_window, 1, "a"*40, "b"*32, 200, "c"*64)

    def test_candidate_metadata_rejects_private_and_wrong_identity(self):
        fixture={"id":p.CONTRACT["repo_id"],"full_name":p.NOOR,"clone_url":p.REMOTE,"private":False,"archived":False}
        with patch.object(p,"api",return_value=fixture): p.verify_target_metadata("synthetic")
        for changed in ({"private":True},{"id":0},{"archived":True}):
            with patch.object(p,"api",return_value={**fixture,**changed}):
                with self.assertRaises(RuntimeError): p.verify_target_metadata("synthetic")

    def test_window_inventory_guard_scope_and_protected_rules(self):
        stamp="2026-12-21T12:00:00Z"
        window_id=99999999
        def rule(i,target,include,exclude,rules):
            return {"id":i,"target":target,"enforcement":"active","conditions":{"ref_name":{"include":include,"exclude":exclude}},
                    "rules":rules,"bypass_actors":[],"created_at":stamp,"updated_at":stamp}
        guard=rule(p.GUARD_ID,"branch",["~ALL"],sorted(p.GUARD_EXCLUSIONS | {p.DEST}),[{"type":"creation"}])
        window=rule(window_id,"branch",[p.DEST],[],[{"type":"creation"}])
        window["bypass_actors"]=[{"actor_id":p.PUBLISHER_APP_ID,"actor_type":"Integration","bypass_mode":"always"}]
        protected={i:rule(i,t,["~ALL"],[],[{"type":"deletion"}]) for i,t in p.PROTECTED_RULE_TARGETS.items()}
        digests={i:p.digest(p.canonical({k:r[k] for k in p.RULE_FIELDS})) for i,r in protected.items()}
        for fault in ("none","omitted_actor","extra_active","historical_reopened","extra_guard_ref","wrong_window_actor","changed_tag_rule","freeze_exclusion"):
            rs=copy.deepcopy({guard["id"]:guard,window_id:window,**protected})
            historical=[{"id":i,"enforcement":"disabled"} for i in p.HISTORICAL_WINDOWS]
            if fault=="extra_active": rs[99988877]=rule(99988877,"branch",["~ALL"],[],[])
            if fault=="historical_reopened": historical[0]["enforcement"]="active"
            if fault=="extra_guard_ref": rs[p.GUARD_ID]["conditions"]["ref_name"]["exclude"].append("refs/heads/other")
            if fault=="omitted_actor": del rs[window_id]["bypass_actors"]
            if fault=="wrong_window_actor": rs[window_id]["bypass_actors"][0]["actor_id"]=999
            if fault=="changed_tag_rule": rs[28172294]["rules"].append({"type":"update"})
            if fault=="freeze_exclusion": rs[28172272]["conditions"]["ref_name"]["exclude"].append(p.DEST)
            def api(path,token):
                if "?" in path: return [*rs.values(),*historical]
                return rs[int(path.rsplit("/",1)[1])]
            with self.subTest(fault=fault),patch.object(p,"PROTECTED_RULE_DIGESTS",digests),patch.object(p,"api",side_effect=api):
                if fault in ("none", "omitted_actor"):
                    revision,deadline=p.window_snapshot(window_id,"synthetic")
                    self.assertEqual(len(revision),64)
                    self.assertEqual(deadline,p.rule_epoch(stamp)+3600)
                else:
                    with self.assertRaises(RuntimeError): p.window_snapshot(window_id,"synthetic")

    def test_workflow_preserves_pre_token_and_repo_scope(self):
        w=(Path(__file__).parent.parent/".github/workflows/publish-g1-cloud-r3.yml").read_text()
        self.assertLess(w.index("permission-preflight"),w.index("Issue dispatcher token"))
        self.assertLess(w.index(" authorize"),w.index("Issue publisher token"))
        self.assertIn("repositories: noor-platform",w)
        self.assertIn("permission-workflows: write",w)
        self.assertIn("environment: noor-publication",w)
        self.assertIn("github.run_attempt == 1",w)
        self.assertNotIn("publish-attestation.yml",w)
        self.assertNotIn("secrets.",w.split("  preflight:")[1].split("  publish:")[0])
        q=(Path(__file__).parent.parent/".github/workflows/qualify-g1-cloud-r3.yml").read_text()
        self.assertNotIn("secrets.",q)
        self.assertNotIn("create-github-app-token",q)


    def test_digest_proof_binds_owner_window_revision_and_run(self):
        contract = p.manifest(99999999, 42, "a" * 40, "b" * 32, 200, "c" * 64)
        expected = p.admin_window_evidence(contract)
        faults = {
            "none": {}, "missing": {}, "tampered": {}, "wrong_owner": {}, "expired": {},
            "wrong_environment": {}, "wrong_reviewer": {}, "extra_review": {},
            "manual_change": {}, "raw_proof": {}, "extra_field": {},
            "stale_revision": {"window_rules_sha256": "d" * 64}, "wrong_run": {"run": 43},
            "wrong_window": {"window_rule_id": 99999998}, "wrong_ref": {"ref": "refs/heads/other"},
            "wrong_installation": {"publisher_installation_id": 999},
            "wrong_actor": {"bypass_actors": [{**p.WINDOW_ACTOR, "actor_id": 999}]},
            "extra_actor": {"bypass_actors": [p.WINDOW_ACTOR, {"actor_id": 999}]},
        }
        for fault, changes in faults.items():
            proof = p.admin_window_commitment({**expected, **changes})
            if fault == "raw_proof":
                proof = expected
            elif fault == "extra_field":
                proof["raw"] = expected
            elif fault == "manual_change":
                proof["admin_evidence_sha256"] = "0" * 64
            body = "```json\n" + json.dumps(proof) + "\n```"
            comment = p.approval_text(contract)
            if fault != "missing":
                comment += " ADMIN-PROOF 101 " + p.digest(body.encode())
            review = {"state": "approved", "user": {"id": p.OWNER_ID, "login": p.OWNER},
                      "environments": [{"id": p.ENV_ID}], "comment": comment}
            response = record(101, body + ("edited" if fault == "tampered" else ""), fault != "wrong_owner")
            if fault == "wrong_environment":
                review["environments"] = [{"id": 0}]
            if fault == "wrong_reviewer":
                review["user"]["id"] = 0
            history = [review, review] if fault == "extra_review" else [review]
            now = 200 if fault == "expired" else 100
            with self.subTest(fault=fault), patch.object(p, "api", return_value=response) as api:
                if fault == "none":
                    self.assertEqual(p.verify_approval(contract, history, now, "synthetic"), comment)
                    api.assert_called_once_with(f"/repos/{p.NOOR}/issues/comments/101", "synthetic")
                else:
                    with self.assertRaises(RuntimeError):
                        p.verify_approval(contract, history, now, "synthetic")


    def test_digest_proof_private_readback_verifies_live_context_before_computing(self):
        contract = p.manifest(99999999, 42, "a" * 40, "b" * 32, 200, "c" * 64)
        metadata = p.review_metadata(contract)
        run = {
            "id": 42, "event": "workflow_dispatch",
            "path": ".github/workflows/publish-g1-cloud-r3.yml", "head_sha": "a" * 40,
            "head_branch": "main", "actor": {"login": p.BOT}, "triggering_actor": {"login": p.BOT},
            "run_attempt": 1, "status": "waiting",
        }
        cases = {
            "valid": {}, "wrong_owner": {}, "wrong_run": {"id": 43}, "wrong_sha": {"head_sha": "d" * 40},
            "retry": {"run_attempt": 2}, "wrong_workflow": {"path": "other.yml"},
            "wrong_trigger": {"triggering_actor": {"login": "other"}}, "closed": {"status": "completed"},
            "stale_revision": {}, "expired_window": {}, "wrong_digest": {},
        }
        for case, changes in cases.items():
            actor = {"id": 0 if case == "wrong_owner" else p.OWNER_ID, "login": p.OWNER}
            snapshot = ("d" * 64 if case == "stale_revision" else "c" * 64,
                        199 if case == "expired_window" else 201)
            inputs = {**metadata, "manifest_sha256": "0" * 64} if case == "wrong_digest" else metadata
            with self.subTest(case=case), patch.object(p, "api", side_effect=[actor, {**run, **changes}]), \
                    patch.object(p, "window_snapshot", return_value=snapshot) as readback:
                if case == "valid":
                    self.assertEqual(p.prepare_admin_commitment(99999999, 42, inputs, "synthetic", 100),
                                     p.admin_window_commitment(p.admin_window_evidence(contract)))
                    readback.assert_called_once_with(99999999, "synthetic", require_admin_view=True)
                else:
                    with self.assertRaises(RuntimeError):
                        p.prepare_admin_commitment(99999999, 42, inputs, "synthetic", 100)

    def test_digest_proof_admin_snapshot_requires_complete_actor_inventory(self):
        stamp = "2026-12-21T12:00:00Z"
        window_id = 99999999

        def rule(identifier, target, include, exclude, actors):
            return {"id": identifier, "target": target, "enforcement": "active",
                    "conditions": {"ref_name": {"include": include, "exclude": exclude}},
                    "rules": [{"type": "creation"}], "bypass_actors": actors,
                    "created_at": stamp, "updated_at": stamp}

        fixture = {
            p.GUARD_ID: rule(p.GUARD_ID, "branch", ["~ALL"], sorted(p.GUARD_EXCLUSIONS | {p.DEST}), []),
            window_id: rule(window_id, "branch", [p.DEST], [], [p.WINDOW_ACTOR]),
            **{i: rule(i, t, ["~ALL"], [], []) for i, t in p.PROTECTED_RULE_TARGETS.items()},
        }
        digests = {i: p.digest(p.canonical({key: fixture[i][key] for key in p.RULE_FIELDS}))
                   for i in p.PROTECTED_RULE_TARGETS}
        for case in ("complete", "missing_window_actors", "missing_guard_actors",
                     "missing_permanent_actors", "unexpected_actor"):
            rules = copy.deepcopy(fixture)
            if case == "missing_window_actors":
                del rules[window_id]["bypass_actors"]
            elif case == "missing_guard_actors":
                del rules[p.GUARD_ID]["bypass_actors"]
            elif case == "missing_permanent_actors":
                del rules[next(iter(digests))]["bypass_actors"]
            elif case == "unexpected_actor":
                rules[window_id]["bypass_actors"].append({"actor_id": 0})

            def api(path, token):
                if "?" in path:
                    return [*rules.values(), *({"id": i, "enforcement": "disabled"}
                                              for i in p.HISTORICAL_WINDOWS)]
                return rules[int(path.rsplit("/", 1)[1])]

            with self.subTest(case=case), patch.object(p, "PROTECTED_RULE_DIGESTS", digests), \
                    patch.object(p, "api", side_effect=api):
                if case == "complete":
                    self.assertEqual(p.window_snapshot(window_id, "synthetic", require_admin_view=True),
                                     p.window_snapshot(window_id, "synthetic"))
                else:
                    with self.assertRaises(RuntimeError):
                        p.window_snapshot(window_id, "synthetic", require_admin_view=True)

    def test_digest_proof_outputs_only_safe_summary_and_private_commitment(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            summary = Path(directory) / "summary"
            env = {"GH_READ_TOKEN": "synthetic", "WINDOW_RULESET_ID": "99999999",
                   "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary),
                   "NOOR_REVIEW_RUN_ID": "42"}
            with patch.dict(os.environ, env), patch.object(p, "verify_authorities"), \
                    patch.object(p, "context", return_value=(42, "a" * 40)), \
                    patch.object(p, "verify_target_metadata"), \
                    patch.object(p, "read_target"), patch.object(p, "ensure_no_drift"), \
                    patch.object(p, "check_ledger_available"), patch.object(p, "checkout_candidate"), \
                    patch.object(p, "window_snapshot", return_value=("c" * 64, 200)), \
                    patch.object(p.time, "time", return_value=100), patch.object(p.sys, "argv", ["p", "prepare"]):
                p.main()
            metadata = json.loads(output.read_text().removeprefix("review_metadata="))
            contract = p.manifest(99999999, 42, "a" * 40, metadata["nonce"], 200, "c" * 64)
            text = summary.read_text()
            self.assertEqual(metadata, p.review_metadata(contract))
            self.assertEqual(json.loads(text.splitlines()[-1]), metadata)
            self.assertNotIn(p.DEST, output.read_text())
            self.assertNotIn(str(p.PUBLISHER_INSTALLATION_ID), output.read_text())
            workflow = (Path(__file__).parent.parent / ".github/workflows/publish-g1-cloud-r3.yml").read_text()
            self.assertEqual(workflow.count("NOOR_REVIEW_METADATA: "), 2)
            self.assertNotIn("NOOR_MANIFEST", workflow)
            for field in (*p.admin_window_evidence(contract), "object", "ledger_base"):
                if field != "manifest_sha256":
                    self.assertNotIn(f'"{field}"', text)
            self.assertNotIn(p.DEST, text)
            self.assertNotIn(str(p.PUBLISHER_INSTALLATION_ID), text)

            commitment = p.admin_window_commitment(p.admin_window_evidence(contract))
            stdout = io.StringIO()
            with patch.dict(os.environ, env), patch.object(p.sys, "argv", ["p", "admin-proof"]), \
                    patch.object(p.sys, "stdin", io.StringIO(json.dumps(p.review_metadata(contract)))), \
                    patch.object(p, "prepare_admin_commitment", return_value=commitment), \
                    patch.object(p, "verify_authorities"), redirect_stdout(stdout):
                p.main()
            self.assertEqual(json.loads(p.exact_block(stdout.getvalue(), "json", 3)), commitment)
            self.assertNotIn(p.DEST, stdout.getvalue())


    def test_digest_proof_downstream_modes_reconstruct_before_any_authorize_or_publish(self):
        contract = p.manifest(99999999, 42, "a" * 40, "b" * 32, 200, "c" * 64)
        metadata = p.review_metadata(contract)
        for mode in ("authorize", "publish"):
            for drift in (False, True):
                env = {"GH_READ_TOKEN": "synthetic", "WINDOW_RULESET_ID": "99999999",
                       "NOOR_REVIEW_METADATA": json.dumps(metadata),
                       "PUBLISHER_TOKEN": "synthetic-publisher", "LEDGER_TOKEN": "synthetic-ledger",
                       "NOOR_PUBLISHER_APP_ID": str(p.PUBLISHER_APP_ID)}
                with self.subTest(mode=mode, drift=drift), patch.dict(os.environ, env), \
                        patch.object(p.sys, "argv", ["p", mode]), patch.object(p, "verify_authorities"), \
                        patch.object(p, "context", return_value=(42, "a" * 40)), \
                        patch.object(p, "window_snapshot", return_value=("d" * 64 if drift else "c" * 64, 200)), \
                        patch.object(p.time, "time", return_value=100), patch.object(p, "api", return_value=[]), \
                        patch.object(p, "verify_approval") as authorize, patch.object(p, "publish") as publish, \
                        redirect_stdout(io.StringIO()):
                    if drift:
                        with self.assertRaisesRegex(RuntimeError, "differs from the preflight manifest"):
                            p.main()
                        authorize.assert_not_called()
                        publish.assert_not_called()
                    else:
                        p.main()
                        if mode == "authorize":
                            authorize.assert_called_once_with(contract, [], 100, "synthetic")
                        else:
                            publish.assert_called_once_with(contract, "synthetic", "synthetic-publisher",
                                                            "synthetic-ledger", p.PUBLISHER_APP_ID)


class LocalGit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env_patch = patch.object(p, "clean_env", return_value={**p.clean_env(), "GIT_ALLOW_PROTOCOL": "file"})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.remote = self.root / "remote"
        self.remote.mkdir()
        p.git(self.remote, "init", "-q")
        p.git(self.remote, "checkout", "-qb", "main")
        p.git(self.remote, "config", "user.name", "Synthetic Reviewer")
        p.git(self.remote, "config", "user.email", "synthetic@example.invalid")
        self.base = self.commit_file("existing.json", "baseline")
        self.reader = self.root / "reader"
        p.git(self.root, "clone", "-q", str(self.remote), str(self.reader))

    def commit_file(self, path, content):
        file = self.remote / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)
        p.git(self.remote, "add", "--", path)
        p.git(self.remote, "commit", "-qm", path)
        return p.git(self.remote, "rev-parse", "HEAD").decode().strip()

    def ledger(self):
        with patch.object(p, "LEDGER_BASE", self.base):
            return p.ledger_ref(self.reader)

    def test_digest_reservation_is_read_back_before_push_and_binds_ambiguous_outcome(self):
        from unittest.mock import Mock

        contract = p.manifest(99999999, 42, "a" * 40, "b" * 32, 200, "c" * 64)
        approval = p.approval_text(contract) + " ADMIN-PROOF 101 " + "d" * 64
        expected = {
            "state": "reserved-outcome-unknown",
            "manifest_sha256": hashlib.sha256(p.canonical(contract)).hexdigest(),
            "approval_sha256": hashlib.sha256(p.canonical({
                "reviewer_id": p.OWNER_ID, "environment_id": p.ENV_ID, "comment": approval,
            })).hexdigest(),
        }
        p.git(self.remote, "config", "receive.denyCurrentBranch", "updateInstead")
        candidate = self.root / "candidate"
        candidate.mkdir()
        original_run = p.run
        attempted = []

        def run(args, cwd, **kwargs):
            command = Path(args[0]).name
            if command == "generate-gate.sh":
                return subprocess.CompletedProcess(args, 0)
            if command == "publish-once.sh":
                head = p.git(self.remote, "rev-parse", "HEAD").decode().strip()
                self.assertEqual(p.git(self.remote, "show", f"{head}:{p.RESERVATION}"),
                                 p.canonical(expected) + b"\n")
                self.assertFalse(p.path_exists(self.remote, head, p.OUTCOME))
                attempted.append(head)
                return subprocess.CompletedProcess(args, 1)
            return original_run(args, cwd, **kwargs)

        live = {"base": p.BASE, "destination": p.OBJECT}
        overrides = {
            "LEDGER_BASE": self.base, "LEDGER_REMOTE": str(self.remote),
            "context": Mock(return_value=(42, "a" * 40)), "verify_authorities": Mock(),
            "api": Mock(return_value=[]), "verify_approval": Mock(return_value=approval),
            "scoped_token": Mock(), "verify_target_metadata": Mock(),
            "checkout_candidate": Mock(return_value=candidate),
            "read_target": Mock(return_value={p.PRODUCT: p.BASE}), "verify_window": Mock(),
            "install_policy": Mock(), "observation": Mock(return_value=live),
            "run": run,
        }
        with ExitStack() as patches, redirect_stdout(io.StringIO()):
            for name, value in overrides.items():
                patches.enter_context(patch.object(p, name, value))
            with self.assertRaisesRegex(RuntimeError, "reconcile the original reservation without retry"):
                p.publish(contract, "synthetic-read", "synthetic-publish", "synthetic-writer",
                          p.PUBLISHER_APP_ID)

        self.assertEqual(len(attempted), 1)
        head = p.git(self.remote, "rev-parse", "HEAD").decode().strip()
        self.assertEqual(p.git(self.remote, "rev-parse", "HEAD^").decode().strip(), attempted[0])
        self.assertEqual(self.ledger(), head)
        outcome = json.loads(p.git(self.remote, "show", f"{head}:{p.OUTCOME}"))
        self.assertEqual(outcome, {
            "state": "requires-reconciliation", "reservation_commit": attempted[0],
            "manifest_sha256": expected["manifest_sha256"], "publisher_exit": 1, "observation": live,
        })

    def test_interleaved_ledger_and_exact_reservation(self):
        old_paths = {"reservations/g1-cloud-r3-f047d0e02ca5.json": "prior reservation",
                     "outcomes/g1-cloud-r3-f047d0e02ca5.json": "prior verified outcome"}
        for path, content in old_paths.items():
            self.base = self.commit_file(path, content)
        reservation = self.commit_file(p.RESERVATION, "R3 reservation")
        self.commit_file("outcomes/other.json", "other outcome")
        p.git(self.remote, "config", "receive.denyCurrentBranch", "updateInstead")
        p.git(self.reader, "config", "user.name", "Synthetic Reviewer")
        p.git(self.reader, "config", "user.email", "synthetic@example.invalid")
        with patch.object(p, "LEDGER_BASE", self.base):
            with self.assertRaisesRegex(RuntimeError, "Existing"):
                p.append_record(self.reader, p.RESERVATION, {}, p.clean_env())
            with self.assertRaisesRegex(RuntimeError, "exact reservation"):
                p.append_record(self.reader, p.OUTCOME, {"reservation_commit": self.base}, p.clean_env())
            outcome = p.append_record(self.reader, p.OUTCOME, {"reservation_commit": reservation}, p.clean_env())
            self.assertEqual(self.ledger(), outcome)
            for path, content in old_paths.items():
                self.assertEqual(p.git(self.reader, "show", f"{outcome}:{path}").decode(), content)
            with self.assertRaisesRegex(RuntimeError, "Existing"):
                p.append_record(self.reader, p.OUTCOME, {"reservation_commit": reservation}, p.clean_env())

    def test_ledger_rejects_mutation_and_out_of_order_events(self):
        for fault in ("modify", "delete", "outcome_first", "rewrite", "merge"):
            with self.subTest(fault=fault):
                p.git(self.remote, "reset", "--hard", self.base)
                if fault == "modify":
                    self.commit_file("existing.json", "changed")
                elif fault == "delete":
                    p.git(self.remote, "rm", "-q", "existing.json")
                    p.git(self.remote, "commit", "-qm", "delete")
                elif fault == "outcome_first":
                    self.commit_file(p.OUTCOME, "outcome")
                elif fault == "rewrite":
                    p.git(self.remote, "commit", "--amend", "-qm", "rewrite")
                else:
                    p.git(self.remote, "checkout", "-qb", "other")
                    self.commit_file("other.json", "other")
                    p.git(self.remote, "checkout", "-q", "main")
                    self.commit_file("main.json", "main")
                    p.git(self.remote, "merge", "--no-ff", "-qm", "merge", "other")
                with self.assertRaises(RuntimeError):
                    self.ledger()

    def test_qualification_pr_merge_ref_rejects_mismatch_before_checkout(self):
        p.git(self.remote, "checkout", "-qb", "review")
        head = self.commit_file("new-workflow.yml", "candidate")
        p.git(self.remote, "checkout", "-q", "main")
        p.git(self.remote, "merge", "--no-ff", "-qm", "PR merge", "review")
        merge = p.git(self.remote, "rev-parse", "HEAD").decode().strip()
        p.git(self.remote, "update-ref", "refs/pull/7/merge", merge)
        workflow = (Path(__file__).parent.parent / ".github/workflows/qualify-g1-cloud-r3.yml").read_text()
        self.assertIn("pull_request:\n    types: [opened, synchronize, reopened]", workflow)
        self.assertNotIn("pull_request_target:", workflow)
        script = re.search(r"run: \|\n((?: {10}[^\n]*\n)+)", workflow)[1]
        # Swap only the transport and protocol for a disposable local Git remote.
        script = script.replace("GIT_ALLOW_PROTOCOL=https", "GIT_ALLOW_PROTOCOL=file")
        script = script.replace(f"https://github.com/{p.CONTROL}.git", str(self.remote))
        for fault, change in (("none", {}), ("wrong_sha", {"GITHUB_SHA": head}),
                              ("wrong_head", {"PR_HEAD_SHA": self.base}),
                              ("wrong_ref", {"GITHUB_REF": "refs/pull/8/merge"})):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.root) as work:
                env = {**p.clean_env(), "GITHUB_SHA": merge, "GITHUB_REF": "refs/pull/7/merge",
                       "PR_NUMBER": "7", "PR_BASE_SHA": self.base, "PR_HEAD_SHA": head, **change}
                result = p.run(["bash", "-c", script], work, env=env, check=False)
                self.assertEqual(result.returncode == 0, fault == "none", result.stderr.decode())
                self.assertEqual((Path(work) / "control/new-workflow.yml").exists(), fault == "none")


class Reconstruction(unittest.TestCase):
    def exercise(self, fault=None):
        with tempfile.TemporaryDirectory() as tmp:
            repo=Path(tmp)
            def git(*argv,data=None):
                return subprocess.run(["git",*argv],cwd=repo,input=data,capture_output=True,check=True).stdout
            git("init","--quiet")
            git("config","user.name","Synthetic Reviewer")
            git("config","user.email","synthetic@example.invalid")
            (repo/"baseline").write_text("baseline\n")
            git("add","baseline")
            git("commit","--quiet","-m","fixture base")
            base=git("rev-parse","HEAD").decode().strip()
            files={path:("fixture "+path+"\n").encode() for path in p.FILES}
            metadata={}
            for path,value in sorted(files.items()):
                dest=repo/path
                dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(value)
                dest.chmod(0o644)
                git("add","--",path)
                metadata[path]=(42,"text",p.digest(value),git("rev-parse",":"+path).decode().strip())
            tree=git("write-tree").decode().strip()
            diff=git("diff","--cached","--binary","--no-renames","--no-ext-diff","--no-textconv","--full-index",base)
            raw=(f"tree {tree}\nparent {base}\nauthor Synthetic <synthetic@example.invalid> 1700000000 +0000\n"
                 f"committer Synthetic <synthetic@example.invalid> 1700000000 +0000\n\nfixture candidate\n").encode()
            obj=git("hash-object","-t","commit","-w","--stdin",data=raw).decode().strip()
            git("reset","--hard",base)
            self.assertFalse((repo/next(iter(files))).exists())
            if fault=="extra": files["other"]=b"other"
            if fault=="blob": files[next(iter(files))]=b"changed"
            if fault=="tree": tree="f"*40
            with patch.multiple(p,BASE=base,TREE=tree,DIFF=p.digest(diff),OBJECT=obj,DEST="refs/heads/pub/"+obj[:12],FILES=metadata):
                if fault is None:
                    p.reconstruct(repo,files,raw)
                    self.assertEqual(git("rev-parse",p.SOURCE).decode().strip(),obj)
                    self.assertEqual(git("cat-file","commit",obj),raw)
                else:
                    with self.assertRaises(RuntimeError): p.reconstruct(repo,files,raw)

    def test_exact_seven_file_reconstruction(self): self.exercise()
    def test_extra_file_rejected(self): self.exercise("extra")
    def test_wrong_blob_rejected(self): self.exercise("blob")
    def test_wrong_tree_rejected(self): self.exercise("tree")


if __name__ == "__main__":
    unittest.main()
