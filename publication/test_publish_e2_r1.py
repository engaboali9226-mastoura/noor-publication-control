"""Focused offline checks for the E2-R1-only publisher delta."""
import base64
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import publish_e2_r1 as p


class E2R1Publisher(unittest.TestCase):
    def test_reject_individual_e2_blob_substitution(self):
        source = Path(os.environ["NOOR_E2_R1_APP_FIXTURE"]).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "candidate"
            subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout",
                            str(source), str(repo)], check=True)
            p.git(repo, "checkout", "--quiet", "--detach", p.BASE)
            delta = base64.b64decode((p.PAYLOAD / "candidate.patch.b64").read_bytes())
            raw = (p.PAYLOAD / "candidate.commit").read_bytes()
            self.assertEqual(len(p.FILES), 6)
            for name in p.FILES:
                with self.subTest(name=name), patch.dict(p.FILES, {name: (p.FILES[name][0], "0" * 40)}):
                    with self.assertRaisesRegex(RuntimeError, "Candidate blob drift"):
                        p.reconstruct(repo, delta, raw)
                    p.git(repo, "read-tree", p.BASE)
            self.assertEqual(p.git(repo, "for-each-ref", "--format=%(refname)", p.SOURCE), b"")

    def test_pinned_prose_and_independent_ci(self):
        records = {p.EXECUTION_AUTHORITY_COMMENT: "owner scope", p.CI_REVIEW_COMMENT: "isolated CI"}
        def read(path, token):
            cid = int(path.split("/")[-1])
            self.assertEqual(path, f"/repos/{p.NOOR}/issues/comments/{cid}")
            return {"id": cid, "issue_url": f"{p.API}/repos/{p.NOOR}/issues/321",
                    "user": {"id": p.OWNER_ID, "login": p.OWNER},
                    "author_association": "OWNER", "body": records[cid]}
        with patch.object(p, "api", side_effect=read), patch.multiple(
            p, EXECUTION_AUTHORITY_SHA256=p.digest(b"owner scope"),
            CI_REVIEW_SHA256=p.digest(b"isolated CI"),
            EXECUTION_SCOPE={**p.EXECUTION_SCOPE, "ci_review_sha256": p.digest(b"isolated CI")},
        ):
            with patch.object(p, "EXECUTION_SCOPE_SHA256", p.digest(p.canonical(p.EXECUTION_SCOPE))):
                p.verify_authorities("offline")
                for cid in records:
                    with self.subTest(cid=cid), patch.dict(records, {cid: records[cid] + " "}):
                        with self.assertRaisesRegex(RuntimeError, "record changed"):
                            p.verify_authorities("offline")
                for field, value in (("destination", p.PRODUCT), ("base", p.OBJECT),
                                     ("publication_attempts", 2), ("protected_prs", 2),
                                     ("merge", True), ("activation", True),
                                     ("independent_relock_required", False),
                                     ("publisher_permissions", {"contents": "write", "workflows": "write"})):
                    with self.subTest(field=field), patch.dict(p.EXECUTION_SCOPE, {field: value}):
                        with self.assertRaisesRegex(RuntimeError, "scope differs"):
                            p.verify_authorities("offline")

    def test_new_workflow_is_only_a_scoped_substitution(self):
        root = Path(__file__).resolve().parents[1] / ".github/workflows"
        old = (root / "publish-scheduler.yml").read_text()
        new = (root / "publish-e2-r1.yml").read_text()
        self.assertEqual(new, old.replace("publish_scheduler", "publish_e2_r1").replace("scheduler", "e2-r1"))
        self.assertIn("publish-e2-r1.yml/dispatches", new)
        self.assertIn("E2-R1", p.approval_text({"run": 1}))
        self.assertEqual(p.DEST, "refs/heads/pub/" + p.OBJECT[:12])
        self.assertEqual(p.KEY, "e2-r1-" + p.OBJECT[:12] + ".json")
        self.assertIn(30561708, p.HISTORICAL_WINDOWS)
        with self.assertRaisesRegex(RuntimeError, "Historical publication window"):
            p.window_snapshot(30561708, None)

    def test_ledger_rollback_to_pre_scheduler_is_rejected(self):
        def read(repo, *args):
            if args[0] == "rev-parse":
                return p.LEDGER_BASE.encode()
            if args[:3] == ("merge-base", "--is-ancestor", p.PRIOR_SCHEDULER_TIP):
                raise RuntimeError("missing scheduler history")
            return b""
        with self.assertRaisesRegex(RuntimeError, "missing scheduler history"):
            p.ledger_ref(None, call=read)
