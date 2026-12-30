"""One-use Policy-v6 publication for the pinned E2-R1 candidate."""
from datetime import datetime
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request

OWNER = "engaboali9226-mastoura"
NOOR = f"{OWNER}/noor-platform"
CONTROL = f"{OWNER}/noor-publication-control"
LEDGER = f"{OWNER}/noor-publication-ledger"
API = "https://api.github.com"
REMOTE = f"https://github.com/{NOOR}.git"
LEDGER_REMOTE = f"https://github.com/{LEDGER}.git"
BASE = "749960f512c013ed7c0b01c67a98d6a6155213c6"
OBJECT = "263ef0c0779c740f5eef5b63f45620ff24890a80"
TREE = "cb91111916f877782a98b2f6df299f547624b217"
DIFF = "568b69092702cb45545924f3851bc59e0905bbccbb9bf4d98479ed16bf07aff5"
RAW_COMMIT_SHA256 = "50b49406c7aaa5b6c83f465dcb69c8c1c518ea14dc095071b1f3fa7ea1ebfd49"
PRODUCT = "refs/heads/product/noor-personal-mvp"
DEST = "refs/heads/pub/263ef0c0779c"
SOURCE = "refs/heads/local/e2-r1-release"
OP = "CREATE_NON_PROTECTED_BRANCH_EXACT_OBJECT"
BOT = "noor-workflow-dispatcher[bot]"
ENV_ID = 30134858517
OWNER_ID = 292347489
PUBLISHER_APP_ID = 6133944
WINDOW_ACTOR = {"actor_id": PUBLISHER_APP_ID, "actor_type": "Integration", "bypass_mode": "always"}
GUARD_ID = 28850487
PROTECTED_RULE_DIGESTS = {
    20030660: "348e665d4c465ea4d5d89d6d809563df2f5d3c19deea6c55586af7bd5ddb0de7",
    28172272: "2abe0083d1a63591ebf0ae1c0c47a3f87e65dcd35189b5619a85fc2a09b1a518",
    28172294: "9237f1d6e6e4433f5711952038f144addcac2b29613c0b327b442169aa30007e",
    28851109: "41b85ee563ff7f193ca566e515a444d3dd8e172f8f7c4f54b55328858277177a",
}
PROTECTED_RULE_TARGETS = {28172272: "branch", 28172294: "tag", 28851109: "branch", 20030660: "branch"}
RULE_FIELDS = ("id", "target", "enforcement", "conditions", "rules")
GUARD_EXCLUSIONS = {
    "refs/heads/review/r386-supabase-integration",
    "refs/heads/refs/heads/work/save-reliability",
    "refs/heads/work/save-reliability",
    "refs/heads/work/r410-durable-save",
    "refs/heads/work/r410-durable-save-clean",
    "refs/heads/work/n2-ci-recovery-20261213",
}
LEDGER_BASE = "c6e09baa6a6b510e21418580d933fcbd831381fd"
PRIOR_SCHEDULER_TIP = "4b82825cb7d207b5d02360d6ca9a9fe6c2319fc5"
KEY = "e2-r1-263ef0c0779c.json"
RESERVATION = f"reservations/{KEY}"
OUTCOME = f"outcomes/{KEY}"
SCRIPT_PATH = "etc/noor-publication/scripts"
HOOK_SHA256 = "879caada86842c9d55bd22eec1c5eea0991ea8a164d158f89db32f21940946ed"
PAYLOAD = Path(__file__).resolve().parent / "e2-r1"
FILES = {
    "apps/noor-runtime/src/noor-r386-g1-sql-commit-adapter.ts": (
        "31eda9d4826d445b07d9e4bcac2128864901ec5c",
        "cbe0d47966e312c6e0a2a0fbff1d07ab31b0b870",
    ),
    "apps/noor-runtime/tests/noor-n2-receipt-http-integration.spec.ts": (
        "c0673ca642f900c5b94fdb2b6c9ef1f75655a55e",
        "8411053fb7a4614cbc1883ab7a49a240fd907c8f",
    ),
    "apps/noor-runtime/tests/noor-r386-g1-sql-commit-adapter.spec.ts": (
        "d10339ffa2c7589b9388fcf3edff02453fd864ec",
        "39edb634c1e27534966547ed58a1eda264c5d401",
    ),
    "apps/noor-runtime/tests/noor-r386-hosted-composition.spec.ts": (
        "40710543512bcf4bb928db76a841946c1aadd7d5",
        "9567aa9bcef93d47d338b33aa78965b2b6fcbb15",
    ),
    "tools/data-foundation/r386/r386-hosted-composition.mjs": (
        "56689bc16b842d8d0966527b20b9f51d8d9c2f6c",
        "2ea279923208496c359f7a8f0eaf804c7fc62801",
    ),
    "tools/data-foundation/r386/s3-runtime-coordinator.mjs": (
        "b0848a451b780488bb4bc0b92913d5f5bb7499ad",
        "2540a916bf0a2d054c56fc20b80f6de880aec6e8",
    ),
}
PUBLISHER_INSTALLATION_ID = 190873420
PUBLISHER_PERMISSIONS = {"contents": "write"}
# Exact owner authority for this scope, independent of run-bound approval.
EXECUTION_AUTHORITY_COMMENT = 8215694948
EXECUTION_AUTHORITY_SHA256 = "f5adeb3c8f3f641a0ab728070f6a1ab09bf426f4765c4322fa93a7afdf867921"
CI_REVIEW_COMMENT = 8215668928
CI_REVIEW_SHA256 = "43f482c59e3911904c3ad84db0f26a3f1365540c64186bd38daf084767ad88eb"
EXECUTION_SCOPE = {
    "base": BASE, "base_ref": PRODUCT, "files": FILES, "diff_sha256": DIFF,
    "ci_review_comment": CI_REVIEW_COMMENT, "ci_review_sha256": CI_REVIEW_SHA256,
    "protected_prs": 1, "merge": False, "activation": False,
    "state": "APPROVED_EXACT_REFERENCE_CREATION_WITH_REVIEWED_CI_TRIGGERS",
    "target": NOOR,
    "candidate": OBJECT,
    "tree": TREE,
    "destination": DEST,
    "publisher_app_id": PUBLISHER_APP_ID,
    "installation_id": PUBLISHER_INSTALLATION_ID,
    "publisher_permissions": PUBLISHER_PERMISSIONS,
    "publication_attempts": 1,
    "existing_ci_trigger_review": "APPROVED_FOR_THIS_REF",
    "independent_relock_required": True,
    "production_deployment": False,
}
# The owner grant is prose. Pin the entire UTF-8 record and the exact reviewed mapping.
EXECUTION_SCOPE_SHA256 = "3edbcd8ac80fba9062fd87467bcbc3d08f7e3e33e917c8ebb4ec6feb3426b490"
CONTRACT = {
    "execution_scope_sha256": EXECUTION_SCOPE_SHA256,
    "target": NOOR, "repo_id": 1284723703, "base": BASE, "base_ref": PRODUCT,
    "publisher_installation_id": PUBLISHER_INSTALLATION_ID,
    "publisher_permissions": PUBLISHER_PERMISSIONS,
    "execution_authority_comment": EXECUTION_AUTHORITY_COMMENT,
    "execution_authority_sha256": EXECUTION_AUTHORITY_SHA256,
    "object": OBJECT, "tree": TREE, "diff_sha256": DIFF, "ref": DEST,
    "prior_scheduler_tip": PRIOR_SCHEDULER_TIP, "ledger_key": KEY, "ledger_base": LEDGER_BASE,
    "source_ref": SOURCE, "operation": OP, "expected_remote": "0" * 40,
    "raw_commit_sha256": RAW_COMMIT_SHA256, "policy_source": BASE,
    "review_environment": ENV_ID, "attempt": 1,
}
HISTORICAL_WINDOWS = {29127735, 29129528, 29132401, 29144390, 29147172, 29166704, 29319210, 29354476, 29355101, 29355801, 29384935, 29423302, 29939189, 29939453, 29944052, 29947730, 29947732,
                      30141404, 30141861, 30142349, 30218123, 30561708}


def require(check, message):
    if not check:
        raise RuntimeError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, target):
        return None


def api(path, token):
    require(isinstance(token, str) and bool(token.strip()), "Missing authenticated GitHub read token")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "NOOR-Control",
               "Authorization": f"Bearer {token}", "Time-Zone": "UTC"}
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(urllib.request.Request(API + path, headers=headers), timeout=20) as reply:
        require(reply.geturl() == API + path, "Unexpected GitHub API redirect")
        return json.load(reply)


def clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    for key in ("LEDGER_TOKEN", "PUBLISHER_TOKEN", "GH_READ_TOKEN", "GITHUB_TOKEN"):
        env.pop(key, None)
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https", LC_ALL="C")
    return env


def run(args, cwd, env=None, data=None, check=True, timeout=90):
    result = subprocess.run(args, cwd=cwd, env=env or clean_env(), input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if check:
        require(result.returncode == 0, f"{Path(args[0]).name} {args[1]} failed ({result.returncode})")
    return result


def git(cwd, *args, **kwargs):
    return run(["git", "-c", "http.followRedirects=false", "-c", "http.sslVerify=true",
                "-c", "core.autocrlf=false", *args], cwd, **kwargs).stdout


def path_exists(repo, ref, path):
    result = run(["git", "cat-file", "-e", f"{ref}:{path}"], repo, check=False)
    require(result.returncode in (0, 128), "Cannot check ledger record")
    return result.returncode == 0


def read_target(cwd):
    output = git(cwd, "ls-remote", "--refs", REMOTE, PRODUCT, DEST).decode().splitlines()
    return dict((ref, obj) for obj, ref in (line.split("\t") for line in output))


def ensure_no_drift(refs):
    require(refs == {PRODUCT: BASE}, "Production base drifted or destination exists")


def verify_target_metadata(read_token):
    repo = api(f"/repos/{NOOR}", read_token)
    require(repo["id"] == CONTRACT["repo_id"] and repo["full_name"] == NOOR
            and repo["clone_url"] == REMOTE and repo["private"] is False and not repo["archived"], "Repository identity mismatch")


def issue_body(comment_id, read_token):
    record = api(f"/repos/{NOOR}/issues/comments/{comment_id}", read_token)
    require(record["id"] == comment_id
            and record["issue_url"] == f"{API}/repos/{NOOR}/issues/321"
            and record["user"]["id"] == OWNER_ID and record["user"]["login"] == OWNER
            and record["author_association"] == "OWNER", "Unexpected evidence source or author")
    return record["body"]


def exact_block(body, language, fence=4):
    ticks = "`" * fence
    blocks = re.findall(r"^" + ticks + re.escape(language) + r"\n([\s\S]*?)^" + ticks + r"[ \t]*$", body, re.MULTILINE)
    require(len(blocks) == 1, "Expected one exact evidence block")
    return blocks[0].encode()


def owner_record(comment_id, sha256, statement, read_token):
    require(type(comment_id) is int and comment_id > 0 and re.fullmatch(r"[0-9a-f]{64}", sha256),
            "Required owner authority is unverified; live execution is disabled")
    body = issue_body(comment_id, read_token)
    require(digest(body.encode()) == sha256, "Owner authority record changed")
    require(json.loads(exact_block(body, "json", 3)) == statement, "Owner authority scope differs")


def verify_authorities(read_token):
    require(digest(canonical(EXECUTION_SCOPE)) == EXECUTION_SCOPE_SHA256,
            "Owner authority scope differs")
    for cid, pin in ((EXECUTION_AUTHORITY_COMMENT, EXECUTION_AUTHORITY_SHA256),
                     (CI_REVIEW_COMMENT, CI_REVIEW_SHA256)):
        require(type(cid) is int and cid > 0 and re.fullmatch(r"[0-9a-f]{64}", pin),
                "Required owner authority is unverified; live execution is disabled")
        require(digest(issue_body(cid, read_token).encode()) == pin, "Pinned E2-R1 record changed")


def reconstruct(repo, patch, raw_commit):
    require(digest(patch) == DIFF, "Pinned candidate patch changed")
    require(digest(raw_commit) == RAW_COMMIT_SHA256, "Pinned raw commit changed")
    for path, (old_blob, _) in FILES.items():
        require(git(repo, "rev-parse", f"{BASE}:{path}").decode().strip() == old_blob,
                "Candidate base blob drift")
    git(repo, "apply", "--cached", "--check", "-", data=patch)
    git(repo, "apply", "--cached", "-", data=patch)
    require(git(repo, "diff", "--cached", "--no-renames", "--name-status", BASE).decode().splitlines()
            == [f"M\t{path}" for path in sorted(FILES)],
            "Candidate must modify only the approved e2-r1 files")
    for path, (_, new_blob) in FILES.items():
        require(git(repo, "rev-parse", f":{path}").decode().strip() == new_blob,
                "Candidate blob drift")
    diff = git(repo, "diff", "--cached", "--binary", "--no-renames",
               "--no-ext-diff", "--no-textconv", "--full-index", BASE)
    require(diff == patch, "Candidate diff drift")
    tree = git(repo, "write-tree").decode().strip()
    require(tree == TREE, "Candidate tree drift")
    headers = raw_commit.split(b"\n\n", 1)[0].splitlines()
    require(headers[:2] == [f"tree {TREE}".encode(), f"parent {BASE}".encode()]
            and not any(line.startswith(b"parent ") for line in headers[2:]), "Unexpected candidate ancestry")
    obj = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", data=raw_commit).decode().strip()
    require(obj == OBJECT and git(repo, "cat-file", "commit", obj) == raw_commit, "Candidate object drift")
    require(DEST == "refs/heads/pub/" + OBJECT[:12], "Policy-v6 destination mismatch")
    git(repo, "reset", "--quiet", "--mixed", BASE)
    git(repo, "update-ref", SOURCE, obj)
    return repo


def checkout_candidate(root):
    repo = root / "candidate"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "remote", "add", "origin", REMOTE)
    git(repo, "remote", "set-url", "--push", "origin", "no_push://noor-personal-dev")
    git(repo, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", BASE)
    require(git(repo, "rev-parse", "FETCH_HEAD").decode().strip() == BASE, "Fetched wrong base")
    git(repo, "checkout", "--quiet", "--detach", BASE)
    return reconstruct(repo, base64.b64decode((PAYLOAD / "candidate.patch.b64").read_bytes()),
                       (PAYLOAD / "candidate.commit").read_bytes())


def context():
    require(os.environ["GITHUB_REPOSITORY"] == CONTROL and
            os.environ["GITHUB_REF"] == "refs/heads/main" and
            os.environ["GITHUB_ACTOR"] == BOT and os.environ["GITHUB_TRIGGERING_ACTOR"] == BOT and
            os.environ["GITHUB_RUN_ATTEMPT"] == "1", "Unexpected workflow context")
    run_id = int(os.environ["GITHUB_RUN_ID"])
    control_sha = os.environ["GITHUB_SHA"]
    require(re.fullmatch(r"[0-9a-f]{40}", control_sha) and run_id > 0, "Invalid workflow identity")
    return run_id, control_sha


def manifest(window, run_id, control_sha, nonce, expiry, rules_digest):
    require(type(window) is int and window > 0 and re.fullmatch(r"[0-9a-f]{32}", nonce)
            and re.fullmatch(r"[0-9a-f]{64}", rules_digest),
            "Invalid window identifier or nonce")
    require(window not in HISTORICAL_WINDOWS, "Historical publication window is ineligible")
    return {**CONTRACT, "run": run_id, "control_sha": control_sha,
            "window_rule_id": window, "window_rules_sha256": rules_digest,
            "publisher_app_id": PUBLISHER_APP_ID, "nonce": nonce, "expires_at": expiry}


def approval_text(contract):
    return f"APPROVE NOOR E2-R1 {digest(canonical(contract))} PUBLISHER-ONLY {PUBLISHER_APP_ID}"


def admin_window_evidence(contract):
    return {
        "state": "ADMIN_WINDOW_BYPASS_VERIFIED",
        "manifest_sha256": digest(canonical(contract)),
        "target": NOOR,
        "ref": DEST,
        "run": contract["run"],
        "window_rule_id": contract["window_rule_id"],
        "window_rules_sha256": contract["window_rules_sha256"],
        "publisher_installation_id": PUBLISHER_INSTALLATION_ID,
        "bypass_actors": [WINDOW_ACTOR],
    }


def admin_window_commitment(evidence):
    return {
        "state": "ADMIN_WINDOW_BYPASS_SHA256_VERIFIED",
        "admin_evidence_sha256": digest(canonical(evidence)),
    }


def review_metadata(contract):
    return {
        "manifest_sha256": digest(canonical(contract)),
        "nonce": contract["nonce"],
        "expires_at": contract["expires_at"],
    }


def reconstruct_review_manifest(window, run_id, control_sha, metadata, read_token, now,
                                *, require_admin_view=False):
    require(isinstance(metadata, dict) and set(metadata) == {"manifest_sha256", "nonce", "expires_at"}
            and isinstance(metadata["nonce"], str), "Malformed preflight review metadata")
    revision, deadline = window_snapshot(window, read_token, require_admin_view=require_admin_view)
    expiry = metadata["expires_at"]
    require(type(expiry) is int and now < expiry <= min(now + 3600, deadline),
            "Manifest expiry does not match the live window")
    contract = manifest(window, run_id, control_sha, metadata["nonce"], expiry, revision)
    require(review_metadata(contract) == metadata, "Live reconstruction differs from the preflight manifest")
    return contract


def prepare_admin_commitment(window, run_id, metadata, read_token, now):
    actor = api("/user", read_token)
    require(actor["id"] == OWNER_ID and actor["login"] == OWNER,
            "Private readback requires the authenticated owner")
    run = api(f"/repos/{CONTROL}/actions/runs/{run_id}", read_token)
    require(run["id"] == run_id and run["event"] == "workflow_dispatch"
            and run["path"] == ".github/workflows/publish-e2-r1.yml"
            and run["head_branch"] == "main" and run["actor"]["login"] == BOT
            and run["triggering_actor"]["login"] == BOT and run["run_attempt"] == 1
            and run["status"] == "waiting", "Unexpected run for private administrative readback")
    contract = reconstruct_review_manifest(window, run_id, run["head_sha"], metadata, read_token, now,
                                           require_admin_view=True)
    return admin_window_commitment(admin_window_evidence(contract))


def verify_approval(contract, history, now, read_token):
    require(now < contract["expires_at"] <= now + 3600, "Manifest expired or lifetime invalid")
    require(len(history) == 1, "Expected exactly one deployment review")
    review = history[0]
    require(review["state"].lower() == "approved" and review["user"]["id"] == OWNER_ID
            and review["user"]["login"] == OWNER
            and [e["id"] for e in review["environments"]] == [ENV_ID], "Unexpected owner or environment review")
    proof = re.fullmatch(
        re.escape(approval_text(contract)) + r" ADMIN-PROOF ([1-9][0-9]*) ([0-9a-f]{64})",
        review["comment"],
    )
    require(proof is not None, "Owner approval must pin independent administrative evidence")
    owner_record(int(proof[1]), proof[2],
                 admin_window_commitment(admin_window_evidence(contract)), read_token)
    return review["comment"]


def rule_epoch(value):
    require(isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value),
        "Missing timezone-aware ruleset timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(parsed.timestamp())


def window_snapshot(window_id, token, *, require_admin_view=False):
    require(window_id not in HISTORICAL_WINDOWS, "Historical publication window is ineligible")
    rules = api(f"/repos/{NOOR}/rulesets?per_page=100", token)
    permanent_ids = {GUARD_ID, *PROTECTED_RULE_DIGESTS}
    require(len(rules) < 100 and
            {rule["id"] for rule in rules if rule["enforcement"] != "disabled"} == permanent_ids | {window_id}
            and {rule["id"] for rule in rules if rule["enforcement"] == "disabled"} >= HISTORICAL_WINDOWS,
            "Unexpected active or historical ruleset inventory")
    ids = (GUARD_ID, window_id, *PROTECTED_RULE_DIGESTS)
    guard, window, *protected_rules = (api(f"/repos/{NOOR}/rulesets/{rule}", token) for rule in ids)
    expected_targets = ("branch", "branch", *(PROTECTED_RULE_TARGETS[i] for i in PROTECTED_RULE_DIGESTS))
    for evidence, identifier, target in zip((guard, window, *protected_rules), ids, expected_targets):
        require(evidence["id"] == identifier and evidence["enforcement"] == "active"
                and evidence["target"] == target, "Missing active ruleset revision")
        rule_epoch(evidence["updated_at"])
    guard_refs = guard["conditions"]["ref_name"]
    if require_admin_view:
        require(all("bypass_actors" in rule for rule in (guard, window, *protected_rules)),
                "Incomplete administrative bypass actor readback")
    for permanent in (guard, *protected_rules):
        require(permanent.get("bypass_actors", []) == [], "Unexpected permanent-rule bypass")
    require(guard_refs["include"] == ["~ALL"]
            and set(guard_refs["exclude"]) == GUARD_EXCLUSIONS | {DEST}
            and len(guard_refs["exclude"]) == len(GUARD_EXCLUSIONS) + 1
            and guard["rules"] == [{"type": "creation"}],
            "Creation guard did not expose only the approved exact-ref exception")
    require(window["conditions"]["ref_name"] == {"include": [DEST], "exclude": []}
            and window["rules"] == [{"type": "creation"}], "Window does not restrict the exact ref")
    if "bypass_actors" in window:
        require(window["bypass_actors"] == [WINDOW_ACTOR], "Wrong exception actor")
    # This snapshot binds only visible metadata. Authorization separately requires the admin readback.
    for protected in protected_rules:
        require(digest(canonical({k: protected[k] for k in RULE_FIELDS})) == PROTECTED_RULE_DIGESTS[protected["id"]],
                "Frozen protections or required CI drifted")
    created = rule_epoch(window["created_at"])
    guard_updated = rule_epoch(guard["updated_at"])
    require(created <= guard_updated, "Window must exist before the guard exception")
    deadline = min(created, guard_updated) + 3600
    revision = digest(canonical([{k: evidence[k] for k in (*RULE_FIELDS, "created_at", "updated_at")}
                                 for evidence in (guard, window, *protected_rules)]))
    return revision, deadline


def verify_window(contract, publisher_token, app_id):
    require(app_id == PUBLISHER_APP_ID, "Configured Publisher app ID differs")
    revision, deadline = window_snapshot(contract["window_rule_id"], publisher_token)
    require(revision == contract["window_rules_sha256"],
            "Ruleset revision drifted after preflight")
    require(contract["expires_at"] <= deadline, "Manifest exceeds the original window lifetime")

def scoped_token(token, repo):
    data = api("/installation/repositories?per_page=100", token)
    require(data["total_count"] == 1 and [r["full_name"] for r in data["repositories"]] == [repo],
            "App token repository scope mismatch")


def git_auth(root, token):
    ask = root / "askpass"
    ask.write_text('#!/bin/sh\ncase "$1" in\nUsername*) printf "%s\\n" x-access-token ;;\nPassword*) printf "%s\\n" "$NOOR_GIT_TOKEN" ;;\n*) exit 1 ;;\nesac\n')
    ask.chmod(0o700)
    return {**clean_env(), "GIT_ASKPASS": str(ask), "NOOR_GIT_TOKEN": token}


def ledger_ref(repo, *, base=LEDGER_BASE, paths=(RESERVATION, OUTCOME), call=git):
    reservation_path, outcome_path = paths
    call(repo, "fetch", "--quiet", "--no-tags", "origin", "refs/heads/main")
    head = call(repo, "rev-parse", "FETCH_HEAD").decode().strip()
    call(repo, "merge-base", "--is-ancestor", base, head)
    if base == LEDGER_BASE:
        call(repo, "merge-base", "--is-ancestor", PRIOR_SCHEDULER_TIP, head)
    commits = call(repo, "rev-list", "--reverse", f"{base}..{head}").decode().splitlines()
    previous = base
    seen = set()
    for commit in commits:
        require(call(repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
                == [commit, previous], "Ledger history is not linear")
        changes = call(repo, "diff", "--no-renames", "--name-status", "-z", previous, commit).split(b"\0")[:-1]
        require(len(changes) == 2 and changes[0] == b"A", "Ledger history must be append-only")
        path = changes[1]
        if path in (reservation_path.encode(), outcome_path.encode()):
            require(path not in seen and (path != outcome_path.encode() or reservation_path.encode() in seen),
                    "Unexpected event in the scoped ledger history")
            seen.add(path)
        previous = commit
    return head


def append_record(repo, path, record, env):
    return append_scoped_record(repo, path, record, env)


def append_scoped_record(repo, path, record, env, *, base=LEDGER_BASE,
                         paths=(RESERVATION, OUTCOME), call=git,
                         expected_tip=None, reservation_content=None):
    reservation_path, outcome_path = paths
    head = ledger_ref(repo, base=base, paths=paths, call=call)
    if expected_tip is not None:
        require(head == expected_tip, "Ledger tip changed; do not retry")
    require(path in paths, "Unexpected ledger path")

    def exists(name):
        return bool(call(repo, "ls-tree", "--full-tree", head, "--", name))

    require(not exists(path), f"Existing {path}; reconcile before any new attempt")
    if path == reservation_path:
        require(not exists(outcome_path), "Existing outcome; reconcile before any new attempt")
    else:
        reservation = call(repo, "log", "-1", "--format=%H", head, "--", reservation_path).decode().strip()
        require(reservation and reservation == record.get("reservation_commit")
                and exists(reservation_path), "Outcome must follow its exact reservation")
        if reservation_content is not None:
            require(call(repo, "show", f"{head}:{reservation_path}") == reservation_content,
                    "Original reservation bytes differ")
    call(repo, "checkout", "--quiet", "--detach", head)
    dest = repo / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    require(dest.resolve().is_relative_to(repo.resolve()) and not dest.exists(),
            "Unsafe ledger file path")
    content = canonical(record) + b"\n"
    with dest.open("xb") as output:
        output.write(content)
    call(repo, "add", "--", path)
    call(repo, "commit", "--quiet", "-m", f"Record {path}")
    new = call(repo, "rev-parse", "HEAD").decode().strip()
    require(call(repo, "diff", "--name-status", head, new).decode().strip() == f"A\t{path}",
            "Ledger write must add only the intended record")
    call(repo, "push", "--porcelain", "origin", f"{new}:refs/heads/main", env=env)
    readback = ledger_ref(repo, base=base, paths=paths, call=call)
    require(call(repo, "merge-base", new, readback).decode().strip() == new
            and call(repo, "show", f"{readback}:{path}") == content,
            "Reservation readback uncertain; stop without retry")
    if expected_tip is not None:
        require(readback == new, "G1 readback tip changed; do not retry")
    if reservation_content is not None:
        require(call(repo, "show", f"{readback}:{reservation_path}") == reservation_content,
                "Original reservation bytes changed")
    print(f"Ledger {path} persisted at {new}", flush=True)
    return new

def observation(cwd):
    try:
        refs = read_target(cwd)
        return {"base": refs.get(PRODUCT), "destination": refs.get(DEST)}
    except Exception:
        return None


def classify(exit_code, live_ref):
    if exit_code == 0 and live_ref == {"base": BASE, "destination": OBJECT}:
        return "verified"
    return "requires-reconciliation"


def install_policy(repo):
    scripts = repo / SCRIPT_PATH
    run([str(scripts / "install-hook.sh"), "--from-commit", BASE, "--confirm"],
        repo, env={**clean_env(), "APPROVED_HOOK_SHA256": HOOK_SHA256})
    run([str(scripts / "install-hook.sh"), "--check"], repo)


def publish(contract, read_token, publisher_token, writer_token, publisher_app_id):
    verify_authorities(read_token)
    run_id, control_sha = context()
    expected = manifest(contract["window_rule_id"], run_id, control_sha, contract["nonce"], contract["expires_at"], contract["window_rules_sha256"])
    require(contract == expected, "Manifest drift")
    review = api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token)
    approval = verify_approval(contract, review, int(time.time()), read_token)
    scoped_token(publisher_token, NOOR)
    scoped_token(writer_token, LEDGER)
    verify_target_metadata(read_token)
    with tempfile.TemporaryDirectory(prefix="noor-e2-r1-") as temp:
        root = Path(temp)
        repo = checkout_candidate(root)
        ensure_no_drift(read_target(repo))
        verify_window(contract, publisher_token, publisher_app_id)
        scripts = repo / SCRIPT_PATH
        install_policy(repo)
        run([str(scripts / "generate-gate.sh"), "--operation", OP, "--source-ref", SOURCE,
             "--source-object", OBJECT, "--destination-ref", DEST, "--required-remote-object", "0" * 40,
             "--authority-id", f"E2-R1-RUN-{run_id}", "--nonce", contract["nonce"],
             "--expires-at", str(contract["expires_at"])], repo)
        ledger = root / "ledger"
        ledger.mkdir()
        git(ledger, "init", "--quiet")
        git(ledger, "remote", "add", "origin", LEDGER_REMOTE)
        git(ledger, "config", "user.name", "NOOR Authorization Ledger Writer")
        git(ledger, "config", "user.email", "ledger-writer@users.noreply.github.com")
        writer_auth = root / "writer"
        writer_auth.mkdir()
        writer_env = git_auth(writer_auth, writer_token)
        reservation_record = {
            "state": "reserved-outcome-unknown",
            "manifest_sha256": digest(canonical(contract)),
            "approval_sha256": digest(canonical({
                "reviewer_id": OWNER_ID, "environment_id": ENV_ID, "comment": approval,
            })),
        }
        reservation = append_record(ledger, RESERVATION, reservation_record, writer_env)
        result = None
        try:
            ensure_no_drift(read_target(repo))
            verify_window(contract, publisher_token, publisher_app_id)
            current_review = api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token)
            require(verify_approval(contract, current_review, int(time.time()), read_token) == approval,
                    "Owner approval changed after reservation; reconcile without retry")
            pub_auth = root / "publisher"
            pub_auth.mkdir()
            result = run([str(scripts / "publish-once.sh")], repo, env=git_auth(pub_auth, publisher_token), check=False)
        finally:
            live = observation(repo)
            status = classify(result.returncode if result else None, live)
            print(f"Publication observation: {json.dumps(live)}; state={status}", flush=True)
            append_record(ledger, OUTCOME, {
                "state": status, "reservation_commit": reservation,
                "manifest_sha256": reservation_record["manifest_sha256"],
                "publisher_exit": result.returncode if result else None, "observation": live,
            }, writer_env)
        require(status == "verified", "Publication is uncertain; reconcile the original reservation without retry")


def check_ledger_available(root):
    ledger = root / "ledger"
    git(root, "clone", "--quiet", "--no-checkout", LEDGER_REMOTE, str(ledger))
    head = ledger_ref(ledger)
    require(not path_exists(ledger, head, RESERVATION)
            and not path_exists(ledger, head, OUTCOME), "Existing E2-R1 record")


def qualify_closed_window(read_token):
    verify_target_metadata(read_token)
    rules = api(f"/repos/{NOOR}/rulesets?per_page=100", read_token)
    require(len(rules) < 100, "Incomplete ruleset inventory")
    require({rule["id"] for rule in rules if rule["enforcement"] == "disabled"} >= HISTORICAL_WINDOWS,
            "A historical publication window is no longer disabled")
    require({rule["id"] for rule in rules if rule["enforcement"] != "disabled"}
            == {GUARD_ID, 28172272, 28172294, 28851109, 20030660},
            "Unexpected active or evaluating ruleset")
    guard = api(f"/repos/{NOOR}/rulesets/{GUARD_ID}", read_token)
    refs = guard["conditions"]["ref_name"]
    require(guard["enforcement"] == "active" and refs["include"] == ["~ALL"]
            and sorted(refs["exclude"]) == sorted(GUARD_EXCLUSIONS)
            and guard["rules"] == [{"type": "creation"}]
            and guard.get("bypass_actors", []) == [], "Creation guard is not closed")
    for identifier, expected in PROTECTED_RULE_DIGESTS.items():
        rule = api(f"/repos/{NOOR}/rulesets/{identifier}", read_token)
        require(digest(canonical({key: rule[key] for key in RULE_FIELDS})) == expected
                and rule.get("bypass_actors", []) == [], "Frozen protections or required CI drifted")
    with tempfile.TemporaryDirectory(prefix="noor-e2-r1-review-") as temp:
        root = Path(temp)
        ensure_no_drift(read_target(root))
        check_ledger_available(root)
        candidate = checkout_candidate(root)
        install_policy(candidate)
        ensure_no_drift(read_target(root))
    print("Closed-window E2-R1 candidate/refs/ledger/rules/hook verified. Live publication is not performed by this mode.")


def main():
    require(len(sys.argv) == 2 and sys.argv[1] in
            {"qualify", "permission-preflight", "prepare", "admin-proof", "authorize", "publish"},
            "Expected one supported mode")
    if sys.argv[1] == "qualify":
        qualify_closed_window(os.environ["GH_READ_TOKEN"])
        return
    verify_authorities(os.environ.get("GH_READ_TOKEN", ""))
    if sys.argv[1] == "permission-preflight":
        print("Pinned exact scope verified; no token issued.")
        return
    if sys.argv[1] == "admin-proof":
        commitment = prepare_admin_commitment(
            int(os.environ["WINDOW_RULESET_ID"]), int(os.environ["NOOR_REVIEW_RUN_ID"]),
            json.load(sys.stdin), os.environ["GH_READ_TOKEN"], int(time.time()))
        print("```json\n" + canonical(commitment).decode() + "\n```")
        return
    run_id, sha = context()
    if sys.argv[1] == "prepare":
        read_token = os.environ["GH_READ_TOKEN"]
        verify_target_metadata(read_token)
        with tempfile.TemporaryDirectory(prefix="noor-e2-r1-preflight-") as temp:
            root = Path(temp)
            ensure_no_drift(read_target(root))
            check_ledger_available(root)
            checkout_candidate(root)
        window = int(os.environ["WINDOW_RULESET_ID"])
        revision, deadline = window_snapshot(window, read_token)
        now = int(time.time())
        expiry = min(now + 3600, deadline)
        require(now < expiry, "Original window has expired")
        contract = manifest(window, run_id, sha, secrets.token_hex(16), expiry, revision)
        metadata = canonical(review_metadata(contract))
        with open(os.environ["GITHUB_OUTPUT"], "ab") as out:
            out.write(b"review_metadata=" + metadata + b"\n")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write("Use the private authenticated admin-proof command to verify this run "
                          "and window against the metadata below. Post only its digest record in "
                          "an owner-authored fenced json block in #321. Bind the comment ID and "
                          "SHA-256 of the exact body in the separate environment approval.\n\n")
            summary.write("    " + metadata.decode() + "\n")
    elif sys.argv[1] in ("authorize", "publish"):
        read_token = os.environ["GH_READ_TOKEN"]
        contract = reconstruct_review_manifest(
            int(os.environ["WINDOW_RULESET_ID"]), run_id, sha,
            json.loads(os.environ["NOOR_REVIEW_METADATA"]), read_token, int(time.time()))
        if sys.argv[1] == "authorize":
            verify_approval(contract, api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token), int(time.time()), read_token)
            print("Owner review binds exact manifest.", flush=True)
        else:
            publish(contract, read_token, os.environ["PUBLISHER_TOKEN"], os.environ["LEDGER_TOKEN"],
                    int(os.environ["NOOR_PUBLISHER_APP_ID"]))
    else:
        raise RuntimeError("Unknown publication mode")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"NOOR publication halted: {exc}", file=sys.stderr)
        sys.exit(1)
