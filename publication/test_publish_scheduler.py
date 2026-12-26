"""Offline scheduler publication contract checks."""
import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import publish_scheduler as p


def record(cid, body, owner=True):
    return {"id": cid, "issue_url": f"{p.API}/repos/{p.NOOR}/issues/321",
            "user": {"id": p.OWNER_ID if owner else 999, "login": p.OWNER},
            "author_association": "OWNER", "body": body}


class SchedulerControls(unittest.TestCase):
    def test_reconstruct_exact_application_candidate(self):
        source = Path(os.environ["NOOR_SCHEDULER_APP_FIXTURE"]).resolve()
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "candidate"
            subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout",
                            str(source), str(repo)], check=True)
            p.git(repo, "checkout", "--quiet", "--detach", p.BASE)
            candidate_patch = base64.b64decode((p.PAYLOAD / "candidate.patch.b64").read_bytes())
            raw = (p.PAYLOAD / "candidate.commit").read_bytes()
            with self.assertRaisesRegex(RuntimeError, "Pinned candidate patch"):
                p.reconstruct(repo, candidate_patch + b" ", raw)
            with self.assertRaisesRegex(RuntimeError, "Pinned raw commit"):
                p.reconstruct(repo, candidate_patch, raw + b" ")
            p.reconstruct(repo, candidate_patch, raw)
            self.assertEqual(p.git(repo, "rev-parse", p.SOURCE).decode().strip(), p.OBJECT)
            self.assertEqual(p.git(repo, "rev-parse", p.SOURCE + "^{tree}").decode().strip(), p.TREE)
            self.assertEqual(p.git(repo, "status", "--porcelain"), b"")

    def test_local_approval_cannot_enter_any_sensitive_mode(self):
        for mode in ("permission-preflight", "prepare", "admin-proof", "authorize", "publish"):
            with self.subTest(mode=mode), patch.object(p.sys, "argv", ["publisher", mode]), \
                    patch.multiple(p, EXECUTION_AUTHORITY_COMMENT=0, EXECUTION_AUTHORITY_SHA256=""), \
                    patch.object(p, "api") as api, patch.object(p, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "owner authority is unverified"):
                    p.main()
                api.assert_not_called()
                run.assert_not_called()

    def test_exact_authority_requires_ci_review_and_relock(self):
        for changes in ({}, {"existing_ci_trigger_review": None},
                        {"independent_relock_required": False}, {"publication_attempts": 2},
                        {"destination": p.PRODUCT},
                        {"publisher_permissions": {"contents": "write", "workflows": "write"}}):
            body = "```json\n" + json.dumps({**p.EXECUTION_SCOPE, **changes}) + "\n```\n"
            with self.subTest(changes=changes), patch.multiple(
                p, EXECUTION_AUTHORITY_COMMENT=1, EXECUTION_AUTHORITY_SHA256=p.digest(body.encode()),
            ), patch.object(p, "api", return_value=record(1, body)):
                if changes:
                    with self.assertRaisesRegex(RuntimeError, "authority scope differs"):
                        p.verify_authorities("synthetic")
                else:
                    p.verify_authorities("synthetic")

    def test_stop_if_base_moves_or_destination_exists(self):
        p.ensure_no_drift({p.PRODUCT: p.BASE})
        for refs in ({p.PRODUCT: p.OBJECT}, {p.PRODUCT: p.BASE, p.DEST: p.OBJECT}):
            with self.assertRaises(RuntimeError):
                p.ensure_no_drift(refs)
        self.assertEqual(p.classify(0, {"base": p.BASE, "destination": p.OBJECT}), "verified")
        self.assertEqual(p.classify(1, {"base": p.BASE, "destination": p.OBJECT}),
                         "requires-reconciliation")

    def test_workflow_is_manual_and_scopes_tokens_after_review(self):
        workflow = (Path(__file__).parent.parent / ".github/workflows/publish-scheduler.yml").read_text()
        self.assertIn("on:\n  workflow_dispatch:", workflow)
        self.assertNotIn("permission-workflows:", workflow)
        self.assertIn("environment: noor-publication", workflow)
        self.assertLess(workflow.index("permission-preflight"), workflow.index("Issue dispatcher token"))
        self.assertLess(workflow.index(" authorize"), workflow.index("id: publisher"))
        self.assertEqual(workflow.count("github.run_attempt == 1"), 2)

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
