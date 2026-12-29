"""Changed-scope test using a disposable local bare repository, never live ledger."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import g1_ledger
import publish_scheduler


class G1LedgerTest(unittest.TestCase):
    def git(self, cwd, *args):
        return subprocess.check_output(["git", "-C", str(cwd), *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()

    def test_reservation_and_outcome_are_exact_single_additions(self):
        with tempfile.TemporaryDirectory() as location:
            root = Path(location)
            remote, repo = root / "remote", root / "writer"
            remote.mkdir()
            repo.mkdir()
            self.git(remote, "init", "--bare", "-q", "--initial-branch=main")
            self.git(repo, "init", "-q", "--initial-branch=main")
            self.git(repo, "config", "user.name", "G1 local fixture")
            self.git(repo, "config", "user.email", "g1-fixture@example.invalid")
            self.git(repo, "commit", "--allow-empty", "-qm", "fixture base")
            self.git(repo, "remote", "add", "origin", str(remote))
            self.git(repo, "push", "-q", "origin", "HEAD:refs/heads/main")
            base = self.git(repo, "rev-parse", "HEAD")
            binding = "b" * 64
            local_env = {**os.environ, "GIT_ALLOW_PROTOCOL": "file"}

            def local_git(cwd, *args, **kwargs):
                kwargs.setdefault("env", local_env)
                return publish_scheduler.git(cwd, *args, **kwargs)

            with patch.object(g1_ledger, "LEDGER_BASE", base), patch.object(g1_ledger, "git", local_git):
                start = time.monotonic()
                reserved = g1_ledger.reserve(repo, binding=binding, expected_tip=base,
                                             deadline=start + 180, env=local_env)
                reserve_seconds = time.monotonic() - start
                with self.assertRaises(RuntimeError):
                    g1_ledger.reserve(repo, binding=binding, expected_tip=base,
                                      deadline=time.monotonic() + 180, env=local_env)
                with self.assertRaises(RuntimeError):
                    g1_ledger.finish(repo, binding="c" * 64, reservation_commit=reserved,
                                     status="completed", deadline=time.monotonic() + 60, env=local_env)
                with self.assertRaises(RuntimeError):
                    g1_ledger.finish(repo, binding=binding, reservation_commit=reserved,
                                     status="completed", deadline=time.monotonic() - 1, env=local_env)
                start = time.monotonic()
                done = g1_ledger.finish(repo, binding=binding, reservation_commit=reserved,
                                        status="completed", deadline=start + 60, env=local_env)
                outcome_seconds = time.monotonic() - start
                with self.assertRaises(RuntimeError):
                    g1_ledger.finish(repo, binding=binding, reservation_commit=reserved,
                                     status="completed", deadline=time.monotonic() + 60, env=local_env)
            self.assertEqual(self.git(remote, "rev-parse", "main"), done)
            self.assertEqual(self.git(remote, "rev-parse", done + "^"), reserved)
            self.assertEqual(self.git(remote, "diff", "--name-status", base, reserved),
                             "A\t" + g1_ledger.RESERVATION)
            self.assertEqual(self.git(remote, "diff", "--name-status", reserved, done),
                             "A\t" + g1_ledger.OUTCOME)
            raw = self.git(remote, "show", done + ":" + g1_ledger.OUTCOME)
            self.assertEqual(json.loads(raw), {"key": g1_ledger.KEY, "binding_sha256": binding,
                                               "status": "completed", "reservation_commit": reserved})
            self.assertEqual(self.git(remote, "show", done + ":" + g1_ledger.RESERVATION),
                             self.git(remote, "show", reserved + ":" + g1_ledger.RESERVATION))
            print(f"Local reservation readback {reserve_seconds:.3f}s; terminal readback {outcome_seconds:.3f}s")


if __name__ == "__main__":
    unittest.main()
