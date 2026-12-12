"""One-use Policy-v6 publication for the pinned ATTESTATION candidate."""
from datetime import datetime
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
BASE = "fa2cc2285a5a4a63cac02b241e023cc3bf300140"
OBJECT = "436779d308b56a585ba718bb1dbdf83f6e963051"
TREE = "07981a2617ce319f33d95cdf0957a264942a5eb9"
DIFF = "12f2b997d8fc7de914345c691837703029dd14acd85c524ffa01cc878185e462"
RAW_COMMIT_SHA256 = "10617c0935795915b82509a59792fe91a661c85dfbe57bb2180ddd8c659240a3"
PRODUCT = "refs/heads/product/noor-personal-mvp"
DEST = "refs/heads/pub/436779d308b5"
SOURCE = "refs/heads/local/attestation"
OP = "CREATE_NON_PROTECTED_BRANCH_EXACT_OBJECT"
BOT = "noor-workflow-dispatcher[bot]"
ENV_ID = 30134858517
OWNER_ID = 292347489
PUBLISHER_APP_ID = 6133944
GUARD_ID = 28850487
PROTECTED_RULE_DIGESTS = {
    28172272: "d7bd8d1ad567959b8578891c223707d0fc69b25e38dce1e14253ae87b12ba85f",
    20030660: "348e665d4c465ea4d5d89d6d809563df2f5d3c19deea6c55586af7bd5ddb0de7",
}
RULE_FIELDS = ("id", "target", "enforcement", "conditions", "rules")
GUARD_EXCLUSIONS = {
    "refs/heads/review/r386-supabase-integration", "refs/heads/refs/heads/work/save-reliability",
    "refs/heads/work/save-reliability", "refs/heads/work/r410-durable-save",
    "refs/heads/work/r410-durable-save-clean",
}
LEDGER_BASE = "a1baab0ddee06deb613cbb1d39a2ae6a656f7788"
KEY = "attestation-436779d308b5.json"
RESERVATION = f"reservations/{KEY}"
OUTCOME = f"outcomes/{KEY}"
SCRIPT_PATH = "etc/noor-publication/scripts"
HOOK_SHA256 = "879caada86842c9d55bd22eec1c5eea0991ea8a164d158f89db32f21940946ed"
EXPECTED_FILE = ".github/workflows/noor-live-release-attestation-r292.yml"
OLD_BLOB = "71b45c2ad9e3a2789f461b82d4ec9a968e97108c"
NEW_BLOB = "06eda9e39d743836ec1246543c0d1b003cbe6d7a"
PUBLISHER_INSTALLATION_ID = 190873420
PUBLISHER_PERMISSIONS = {"contents": "write", "workflows": "write"}
# Administrative grant and explicit review-stage owner authority; publication gates remain independent.
WORKFLOW_AUTHORITY_COMMENT = 7647639493
WORKFLOW_AUTHORITY_SHA256 = "623d1a19c86bae9225491cfe61720d7bbfb93c98846dd95eaa3850baf4c50687"
CONTRACT = {
    "target": NOOR, "repo_id": 1284723703, "base": BASE, "base_ref": PRODUCT,
    "publisher_installation_id": PUBLISHER_INSTALLATION_ID,
    "publisher_permissions": PUBLISHER_PERMISSIONS,
    "workflow_authority_comment": WORKFLOW_AUTHORITY_COMMENT,
    "workflow_authority_sha256": WORKFLOW_AUTHORITY_SHA256,
    "object": OBJECT, "tree": TREE, "diff_sha256": DIFF, "ref": DEST,
    "source_ref": SOURCE, "operation": OP, "expected_remote": "0" * 40,
    "raw_commit_sha256": RAW_COMMIT_SHA256, "policy_source": BASE, "review_environment": ENV_ID, "attempt": 1,
}
EVIDENCE_COMMENT = 7634971077
HISTORICAL_WINDOWS = {29127735, 29129528, 29132401, 29147172, 29166704, 29144390, 29319210}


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
               "Authorization": f"Bearer {token}"}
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


def run(args, cwd, env=None, data=None, check=True):
    result = subprocess.run(args, cwd=cwd, env=env or clean_env(), input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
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
            and repo["clone_url"] == REMOTE and not repo["archived"], "Repository identity mismatch")


def read_evidence(read_token):
    comment = api(f"/repos/{NOOR}/issues/comments/{EVIDENCE_COMMENT}", read_token)
    require(comment["id"] == EVIDENCE_COMMENT and
            comment["issue_url"] == f"{API}/repos/{NOOR}/issues/303", "Unexpected evidence source")
    patch = re.search(r"^````diff\n([\s\S]*?)^````$", comment["body"], re.MULTILINE)
    raw = re.search(r"^```\n([\s\S]*?)^```$", comment["body"], re.MULTILINE)
    require(patch is not None and raw is not None, "Missing pinned candidate evidence")
    diff, commit = patch[1].encode(), raw[1].encode()
    require(digest(diff) == DIFF, "Pinned patch input changed")
    require(digest(commit) == RAW_COMMIT_SHA256, "Pinned raw commit input changed")
    return diff, commit


def verify_permission_authority(read_token):
    """Check a pinned owner administrative attestation, not a live API grant.

    This cannot grant a permission. It fails before any API request while
    the two pins are unset. The record must follow an actual authorized
    installation inspection; the token action must separately request only
    the exact permissions below and will fail if GitHub has not granted them.
    """
    require(type(WORKFLOW_AUTHORITY_COMMENT) is int and WORKFLOW_AUTHORITY_COMMENT > 0
            and re.fullmatch(r"[0-9a-f]{64}", WORKFLOW_AUTHORITY_SHA256),
            "Workflow permission authority is unverified; live execution is disabled")
    record = api(f"/repos/{NOOR}/issues/comments/{WORKFLOW_AUTHORITY_COMMENT}", read_token)
    require(record["id"] == WORKFLOW_AUTHORITY_COMMENT
            and record["issue_url"] == f"{API}/repos/{NOOR}/issues/303"
            and record["user"]["id"] == OWNER_ID and record["user"]["login"] == OWNER,
            "Permission authority record identity differs")
    require(digest(record["body"].encode()) == WORKFLOW_AUTHORITY_SHA256,
            "Permission authority record changed")
    blocks = re.findall(r"^```json\n([\s\S]*?)^```$", record["body"], re.MULTILINE)
    require(len(blocks) == 1, "Expected one exact permission authority statement")
    statement = json.loads(blocks[0])
    require(statement == {
        "state": "APPROVED_WORKFLOWS_WRITE_VERIFIED",
        "app_id": PUBLISHER_APP_ID,
        "installation_id": PUBLISHER_INSTALLATION_ID,
        "target": NOOR,
        "candidate": OBJECT,
        "permissions": PUBLISHER_PERMISSIONS,
        "repository_scope": [NOOR],
    }, "Permission authority scope differs")


def checkout_candidate(root, read_token):
    repo = root / "candidate"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "remote", "add", "origin", REMOTE)
    git(repo, "remote", "set-url", "--push", "origin", "no_push://noor-personal-dev")
    git(repo, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", BASE)
    require(git(repo, "rev-parse", "FETCH_HEAD").decode().strip() == BASE, "Fetched wrong base")
    git(repo, "checkout", "--quiet", "--detach", BASE)
    patch, raw_commit = read_evidence(read_token)
    git(repo, "apply", "--cached", "-", data=patch)
    diff = git(repo, "diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", "--full-index", BASE)
    require(digest(diff) == DIFF, "Candidate diff drift")
    require(git(repo, "diff", "--cached", "--name-status", BASE).decode().strip()
            == f"M\t{EXPECTED_FILE}", "Candidate must change only the attestation workflow")
    require(git(repo, "rev-parse", f"{BASE}:{EXPECTED_FILE}").decode().strip() == OLD_BLOB
            and git(repo, "rev-parse", f":{EXPECTED_FILE}").decode().strip() == NEW_BLOB,
            "Attestation file blob identity drifted")
    tree = git(repo, "write-tree").decode().strip()
    require(tree == TREE, "Candidate tree drift")
    headers = raw_commit.split(b"\n\n", 1)[0].splitlines()
    require(headers[:2] == [f"tree {TREE}".encode(), f"parent {BASE}".encode()]
            and not any(line.startswith(b"parent ") for line in headers[2:]), "Unexpected candidate ancestry")
    obj = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", data=raw_commit).decode().strip()
    require(obj == OBJECT and git(repo, "cat-file", "commit", obj) == raw_commit, "Candidate object drift")
    git(repo, "reset", "--quiet", "--mixed", BASE)
    git(repo, "update-ref", SOURCE, obj)
    return repo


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
    return f"APPROVE NOOR ATTESTATION {digest(canonical(contract))} PUBLISHER-ONLY {PUBLISHER_APP_ID}"


def verify_approval(contract, history, now):
    require(now < contract["expires_at"] <= now + 3600, "Manifest expired or lifetime invalid")
    require(len(history) == 1, "Expected exactly one deployment review")
    review = history[0]
    require(review["state"].lower() == "approved" and review["user"]["id"] == OWNER_ID
            and review["user"]["login"] == OWNER
            and [e["id"] for e in review["environments"]] == [ENV_ID]
            and review["comment"] == approval_text(contract), "Owner approval does not bind this manifest")


def rule_epoch(value):
    require(isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value),
        "Missing timezone-aware ruleset timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(parsed.timestamp())


def window_snapshot(window_id, token):
    require(window_id not in HISTORICAL_WINDOWS, "Historical publication window is ineligible")
    ids = (GUARD_ID, window_id, 28172272, 20030660)
    guard, window, freeze, production = (api(f"/repos/{NOOR}/rulesets/{rule}", token) for rule in ids)
    for evidence, identifier in zip((guard, window, freeze, production), ids):
        require(evidence["id"] == identifier and evidence["enforcement"] == "active"
                and evidence["target"] == "branch",
                "Missing active branch ruleset revision")
        rule_epoch(evidence["updated_at"])
    guard_refs = guard["conditions"]["ref_name"]
    for permanent in (guard, freeze, production):
        require(permanent.get("bypass_actors", []) == [], "Unexpected permanent-rule bypass")
    require(guard_refs["include"] == ["~ALL"]
            and set(guard_refs["exclude"]) == GUARD_EXCLUSIONS | {DEST}
            and len(guard_refs["exclude"]) == len(GUARD_EXCLUSIONS) + 1
            and [rule["type"] for rule in guard["rules"]] == ["creation"],
            "Creation guard did not expose only the approved exact-ref exception")
    require(window["conditions"]["ref_name"] == {"include": [DEST], "exclude": []}
            and [rule["type"] for rule in window["rules"]] == ["creation"],
            "Window does not restrict the exact ref")
    expected_actor = {"actor_id": PUBLISHER_APP_ID, "actor_type": "Integration", "bypass_mode": "always"}
    if "bypass_actors" in window:
        require(window["bypass_actors"] == [expected_actor], "Wrong exception actor")
    # The owner's exact review attests to the admin-only actor list. The app has no Administration scope.
    for protected in (freeze, production):
        projection = {k: protected[k] for k in RULE_FIELDS}
        require(digest(canonical(projection)) == PROTECTED_RULE_DIGESTS[protected["id"]],
                "Frozen protections or required CI drifted")
    # Start the maximum lifetime no later than creation of this temporary
    # rule or the guard change, not the later preflight time.
    created = rule_epoch(window["created_at"])
    guard_updated = rule_epoch(guard["updated_at"])
    require(created <= guard_updated, "Window must exist before the guard exception")
    deadline = min(created, guard_updated) + 3600
    revision = digest(canonical([{k: evidence[k] for k in (*RULE_FIELDS, "created_at", "updated_at")}
                                 for evidence in (guard, window, freeze, production)]))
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


def ledger_ref(repo):
    git(repo, "fetch", "--quiet", "--no-tags", "origin", "refs/heads/main")
    head = git(repo, "rev-parse", "FETCH_HEAD").decode().strip()
    git(repo, "merge-base", "--is-ancestor", LEDGER_BASE, head)
    commits = git(repo, "rev-list", "--reverse", f"{LEDGER_BASE}..{head}").decode().splitlines()
    previous = LEDGER_BASE
    seen = set()
    for commit in commits:
        require(git(repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
                == [commit, previous], "Ledger history is not linear")
        changes = git(repo, "diff", "--name-status", previous, commit).decode().splitlines()
        require(len(changes) == 1 and changes[0].startswith("A\t"), "Ledger history must be append-only")
        path = changes[0][2:]
        require(path in (RESERVATION, OUTCOME) and path not in seen
                and (path != OUTCOME or RESERVATION in seen), "Unexpected event in the ATTESTATION ledger history")
        seen.add(path)
        previous = commit
    return head


def append_record(repo, path, record, env):
    head = ledger_ref(repo)
    require(path in (RESERVATION, OUTCOME), "Unexpected ledger path")
    require(not path_exists(repo, head, path), f"Existing {path}; reconcile before any new attempt")
    if path == RESERVATION:
        require(not path_exists(repo, head, OUTCOME), "Existing outcome; reconcile before any new attempt")
    else:
        require(path == OUTCOME and head == record.get("reservation_commit")
                and path_exists(repo, head, RESERVATION), "Outcome must follow its exact reservation")
    git(repo, "checkout", "--quiet", "--detach", head)
    dest = repo / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    require(dest.resolve().is_relative_to(repo.resolve()) and not dest.exists(),
            "Unsafe ledger file path")
    content = canonical(record) + b"\n"
    with dest.open("xb") as output:
        output.write(content)
    git(repo, "add", "--", path)
    git(repo, "commit", "--quiet", "-m", f"Record {path}")
    new = git(repo, "rev-parse", "HEAD").decode().strip()
    require(git(repo, "diff", "--name-status", head, new).decode().strip() == f"A\t{path}",
            "Ledger write must add only the intended record")
    git(repo, "push", "--porcelain", "origin", f"{new}:refs/heads/main", env=env)
    readback = ledger_ref(repo)
    require(readback == new and git(repo, "show", f"{readback}:{path}") == content,
            "Reservation readback uncertain; stop without retry")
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
    verify_permission_authority(read_token)
    run_id, control_sha = context()
    expected = manifest(contract["window_rule_id"], run_id, control_sha, contract["nonce"], contract["expires_at"], contract["window_rules_sha256"])
    require(contract == expected, "Manifest drift")
    review = api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token)
    verify_approval(contract, review, int(time.time()))
    scoped_token(publisher_token, NOOR)
    scoped_token(writer_token, LEDGER)
    verify_target_metadata(read_token)
    with tempfile.TemporaryDirectory(prefix="noor-attestation-") as temp:
        root = Path(temp)
        repo = checkout_candidate(root, read_token)
        ensure_no_drift(read_target(repo))
        verify_window(contract, publisher_token, publisher_app_id)
        scripts = repo / SCRIPT_PATH
        install_policy(repo)
        run([str(scripts / "generate-gate.sh"), "--operation", OP, "--source-ref", SOURCE,
             "--source-object", OBJECT, "--destination-ref", DEST, "--required-remote-object", "0" * 40,
             "--authority-id", f"ATTESTATION-RUN-{run_id}", "--nonce", contract["nonce"],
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
        reservation = append_record(ledger, RESERVATION, {
            "state": "reserved-outcome-unknown", "manifest": contract,
            "approval": {"reviewer_id": OWNER_ID, "environment_id": ENV_ID,
                         "comment": approval_text(contract)},
        }, writer_env)
        result = None
        try:
            ensure_no_drift(read_target(repo))
            verify_window(contract, publisher_token, publisher_app_id)
            current_review = api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token)
            verify_approval(contract, current_review, int(time.time()))
            pub_auth = root / "publisher"
            pub_auth.mkdir()
            result = run([str(scripts / "publish-once.sh")], repo, env=git_auth(pub_auth, publisher_token), check=False)
        finally:
            live = observation(repo)
            status = classify(result.returncode if result else None, live)
            print(f"Publication observation: {json.dumps(live)}; state={status}", flush=True)
            append_record(ledger, OUTCOME, {
                "state": status, "reservation_commit": reservation, "manifest_sha256": digest(canonical(contract)),
                "publisher_exit": result.returncode if result else None, "observation": live,
            }, writer_env)
        require(status == "verified", "Publication is uncertain; reconcile the original reservation without retry")


def check_ledger_available(root):
    ledger = root / "ledger"
    git(root, "clone", "--quiet", "--no-checkout", LEDGER_REMOTE, str(ledger))
    head = ledger_ref(ledger)
    require(head == LEDGER_BASE and not path_exists(ledger, head, RESERVATION)
            and not path_exists(ledger, head, OUTCOME), "Ledger baseline drift or existing ATTESTATION record")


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
    with tempfile.TemporaryDirectory(prefix="noor-attestation-review-") as temp:
        root = Path(temp)
        ensure_no_drift(read_target(root))
        check_ledger_available(root)
        candidate = checkout_candidate(root, read_token)
        install_policy(candidate)
        ensure_no_drift(read_target(root))
    print("Closed-window ATTESTATION candidate/refs/ledger/rules/hook verified. Workflow installation permission and live publication are NOT verified by this mode.")


def main():
    require(len(sys.argv) == 2 and sys.argv[1] in
            {"qualify", "permission-preflight", "prepare", "authorize", "publish"},
            "Expected one supported mode")
    if sys.argv[1] == "qualify":
        qualify_closed_window(os.environ["GH_READ_TOKEN"])
        return
    verify_permission_authority(os.environ.get("GH_READ_TOKEN", ""))
    if sys.argv[1] == "permission-preflight":
        print("Pinned administrative permission authority verified; no token issued.")
        return
    run_id, sha = context()
    if sys.argv[1] == "prepare":
        read_token = os.environ["GH_READ_TOKEN"]
        verify_target_metadata(read_token)
        with tempfile.TemporaryDirectory(prefix="noor-attestation-preflight-") as temp:
            root = Path(temp)
            ensure_no_drift(read_target(root))
            check_ledger_available(root)
            checkout_candidate(root, read_token)
        window = int(os.environ["WINDOW_RULESET_ID"])
        revision, deadline = window_snapshot(window, read_token)
        now = int(time.time())
        expiry = min(now + 3600, deadline)
        require(now < expiry, "Original window has expired")
        contract = manifest(window, run_id, sha, secrets.token_hex(16), expiry, revision)
        with open(os.environ["GITHUB_OUTPUT"], "ab") as out:
            out.write(b"manifest=" + canonical(contract) + b"\n")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write("Verify the Publisher-only exception in admin GitHub Settings and compare the exact manifest. Paste this string in the GitHub environment approval comment after verifying both.\n\n")
            summary.write(approval_text(contract) + "\n\n    " + canonical(contract).decode() + "\n")
    elif sys.argv[1] in ("authorize", "publish"):
        contract = json.loads(os.environ["NOOR_MANIFEST"])
        expected = manifest(int(os.environ["WINDOW_RULESET_ID"]), run_id, sha, contract["nonce"], contract["expires_at"], contract["window_rules_sha256"])
        require(expected == contract, "Manifest changed since preflight")
        read_token = os.environ["GH_READ_TOKEN"]
        if sys.argv[1] == "authorize":
            verify_approval(contract, api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token), int(time.time()))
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
