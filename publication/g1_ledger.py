"""Fixed G1 records for the installed ledger writer's authorized job.

The caller must separately verify the owner writer grant, exact run/READY or
terminal evidence and app/installation scope before calling this module.
There is deliberately no credential acquisition or dispatch entrypoint here.
"""

from pathlib import Path
import re
import time

from publish_scheduler import append_scoped_record, canonical, git, require

LEDGER_BASE = "4b82825cb7d207b5d02360d6ca9a9fe6c2319fc5"
KEY = "g1-original-5bf8509718c33d5a7de694471fb34961d16cba2124caf735f28c6e0ee3d10f17.json"
RESERVATION = "g1-execution/reservations/" + KEY
OUTCOME = "g1-execution/outcomes/" + KEY
PATHS = (RESERVATION, OUTCOME)


def _append(repo, path, record, env, tip, deadline, reservation_content=None):
    require(type(tip) is str and re.fullmatch("[0-9a-f]{40}", tip), "Invalid ledger tip")
    duration = deadline - time.monotonic()
    allowed = 60 if path == OUTCOME else 180
    require(0 < duration <= allowed, "Invalid G1 writer deadline")

    def bounded_git(cwd, *args, **kwargs):
        remaining = deadline - time.monotonic()
        require(remaining > 0, "G1 writer deadline expired; reconcile without retry")
        return git(cwd, *args, timeout=remaining, **kwargs)

    commit = append_scoped_record(
        Path(repo), path, record, env, base=LEDGER_BASE, paths=PATHS, call=bounded_git,
        expected_tip=tip, reservation_content=reservation_content,
    )
    require(time.monotonic() < deadline, "G1 writer readback missed deadline; do not retry")
    return commit


def _reservation(binding):
    require(type(binding) is str and re.fullmatch("[0-9a-f]{64}", binding), "Invalid G1 binding")
    return {"key": KEY, "binding_sha256": binding, "status": "reserved"}


def reserve(repo, *, binding, expected_tip, deadline, env):
    return _append(repo, RESERVATION, _reservation(binding), env, expected_tip, deadline)


def finish(repo, *, binding, reservation_commit, status, deadline, env):
    require(status in ("completed", "failed"), "Invalid terminal G1 status")
    reservation = _reservation(binding)
    outcome = {**reservation, "status": status, "reservation_commit": reservation_commit}
    return _append(repo, OUTCOME, outcome, env, reservation_commit, deadline,
                   reservation_content=canonical(reservation) + b"\n")
