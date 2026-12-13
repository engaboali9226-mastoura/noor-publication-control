"""One-use Policy-v6 publication for the pinned N2 candidate."""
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
BASE = "aec2ead560b15aa900f09da27ce93f70e723d011"
OBJECT = "baac6f2f6109126bae6a5403a0f0795f76c47aee"
TREE = "a8272379b4e532e4080cc96b9342742b27de0eae"
DIFF = "f011c758823e9d80154636f2594a8849b671219cbb8de9f7d89f714ae464f23f"
RAW_COMMIT_SHA256 = "859bfd69f3cb220a4e1131381c7731edded20f307706238271cf0437d34c110e"
PRODUCT = "refs/heads/product/noor-personal-mvp"
REVIEW_BRANCH = "refs/heads/work/n2-ci-recovery-20261213"
REVIEW_PULL = "refs/pull/317/head"
OLD_DEST = "refs/heads/pub/db23db624b43"
OLD_WINDOW = 29384935
DEST = "refs/heads/pub/baac6f2f6109"
SOURCE = "refs/heads/local/n2-baac6f2"
OP = "CREATE_NON_PROTECTED_BRANCH_EXACT_OBJECT"
BOT = "noor-workflow-dispatcher[bot]"
ENV_ID = 30134858517
OWNER_ID = 292347489
PUBLISHER_APP_ID = 6133944
GUARD_ID = 28850487
PROTECTED_RULE_DIGESTS = {
    28172272: "2abe0083d1a63591ebf0ae1c0c47a3f87e65dcd35189b5619a85fc2a09b1a518",
    20030660: "348e665d4c465ea4d5d89d6d809563df2f5d3c19deea6c55586af7bd5ddb0de7",
}
RULE_FIELDS = ("id", "target", "enforcement", "conditions", "rules")
GUARD_EXCLUSIONS = {
    "refs/heads/review/r386-supabase-integration", "refs/heads/refs/heads/work/save-reliability",
    "refs/heads/work/save-reliability", "refs/heads/work/r410-durable-save",
    "refs/heads/work/r410-durable-save-clean", REVIEW_BRANCH,
}
LEDGER_BASE = "df89523c0aced7368f2d7e46c57f8a1b0eff42c5"
KEY = "n2-baac6f2f6109.json"
RESERVATION = f"reservations/{KEY}"
OUTCOME = f"outcomes/{KEY}"
SCRIPT_PATH = "etc/noor-publication/scripts"
HOOK_SHA256 = "879caada86842c9d55bd22eec1c5eea0991ea8a164d158f89db32f21940946ed"
CONTRACT = {
    "target": NOOR, "repo_id": 1284723703, "base": BASE, "base_ref": PRODUCT,
    "object": OBJECT, "tree": TREE, "diff_sha256": DIFF, "ref": DEST,
    "source_ref": SOURCE, "operation": OP, "expected_remote": "0" * 40,
    "policy_source": BASE, "review_environment": ENV_ID, "attempt": 1,
}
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
    output = git(cwd, "ls-remote", "--refs", REMOTE, PRODUCT, REVIEW_BRANCH, DEST).decode().splitlines()
    return dict((ref, obj) for obj, ref in (line.split("\t") for line in output))


def ensure_no_drift(refs):
    require(refs == {PRODUCT: BASE, REVIEW_BRANCH: OBJECT}, "Production base drifted or destination exists")


def verify_target_metadata(read_token):
    repo = api(f"/repos/{NOOR}", read_token)
    require(repo["id"] == CONTRACT["repo_id"] and repo["full_name"] == NOOR
            and repo["clone_url"] == REMOTE and not repo["archived"], "Repository identity mismatch")


def checkout_candidate(root, read_token):
    pr = api(f"/repos/{NOOR}/pulls/317", read_token)
    require(pr["state"] == "open" and pr["head"]["sha"] == OBJECT
            and pr["head"]["repo"]["full_name"] == NOOR
            and f"refs/heads/{pr['head']['ref']}" == REVIEW_BRANCH
            and pr["base"]["sha"] == BASE and f"refs/heads/{pr['base']['ref']}" == PRODUCT,
            "PR #317 identity or head/base drift")
    repo = root / "candidate"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "remote", "add", "origin", REMOTE)
    git(repo, "remote", "set-url", "--push", "origin", "no_push://noor-personal-dev")
    git(repo, "fetch", "--quiet", "--no-tags", "origin", REVIEW_PULL)
    require(git(repo, "rev-parse", "FETCH_HEAD").decode().strip() == OBJECT, "Fetched wrong PR object")
    git(repo, "merge-base", "--is-ancestor", BASE, OBJECT)
    require(git(repo, "rev-parse", f"{OBJECT}^{{tree}}").decode().strip() == TREE, "Candidate tree drift")
    require(digest(git(repo, "cat-file", "commit", OBJECT)) == RAW_COMMIT_SHA256, "Raw commit drift")
    git(repo, "diff", "--check", BASE, OBJECT)
    diff = git(repo, "diff", "--binary", "--no-ext-diff", "--no-textconv", "--full-index", BASE, OBJECT)
    require(digest(diff) == DIFF, "Candidate diff drift")
    git(repo, "checkout", "--quiet", "--detach", BASE)
    require(not git(repo, "status", "--porcelain"), "Unexpected changes before installing publisher")
    git(repo, "update-ref", SOURCE, OBJECT, "0" * 40)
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
    return {**CONTRACT, "owner_exception_comment": 7677393176, "run": run_id, "control_sha": control_sha,
            "window_rule_id": window, "window_rules_sha256": rules_digest,
            "publisher_app_id": PUBLISHER_APP_ID, "nonce": nonce, "expires_at": expiry}


def approval_text(contract):
    return f"APPROVE NOOR N2 GUARDED SAVE {digest(canonical(contract))} PUBLISHER-ONLY {PUBLISHER_APP_ID}"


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
    require(window_id != OLD_WINDOW, "Historical window cannot be reused")
    old_window = api(f"/repos/{NOOR}/rulesets/{OLD_WINDOW}", token)
    require(old_window["id"] == OLD_WINDOW and old_window["enforcement"] == "disabled",
            "Consumed historical window must be disabled")
    ids = (GUARD_ID, window_id, 28172272, 20030660)
    guard, window, freeze, production = (api(f"/repos/{NOOR}/rulesets/{rule}", token) for rule in ids)
    for evidence, identifier in zip((guard, window, freeze, production), ids):
        require(evidence["id"] == identifier and evidence["enforcement"] == "active"
                and evidence["target"] == "branch",
                "Missing active branch ruleset revision")
        rule_epoch(evidence["updated_at"])
    guard_refs = guard["conditions"]["ref_name"]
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
                and (path != OUTCOME or RESERVATION in seen), "Unexpected event in the N2 ledger history")
        seen.add(path)
        previous = commit
    return head


def append_record(repo, path, record, env):
    head = ledger_ref(repo)
    require(not path_exists(repo, head, path), f"Existing {path}; reconcile before any new attempt")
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
    run_id, control_sha = context()
    expected = manifest(contract["window_rule_id"], run_id, control_sha, contract["nonce"], contract["expires_at"], contract["window_rules_sha256"])
    require(contract == expected, "Manifest drift")
    review = api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token)
    verify_approval(contract, review, int(time.time()))
    scoped_token(publisher_token, NOOR)
    scoped_token(writer_token, LEDGER)
    verify_target_metadata(read_token)
    with tempfile.TemporaryDirectory(prefix="noor-n2-") as temp:
        root = Path(temp)
        repo = checkout_candidate(root, read_token)
        ensure_no_drift(read_target(repo))
        verify_window(contract, publisher_token, publisher_app_id)
        scripts = repo / SCRIPT_PATH
        install_policy(repo)
        run([str(scripts / "generate-gate.sh"), "--operation", OP, "--source-ref", SOURCE,
             "--source-object", OBJECT, "--destination-ref", DEST, "--required-remote-object", "0" * 40,
             "--authority-id", f"N2-GUARDED-RUN-{run_id}", "--nonce", contract["nonce"],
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
            verify_approval(contract, review, int(time.time()))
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


def qualify(read_token):
    verify_target_metadata(read_token)
    guard = api(f"/repos/{NOOR}/rulesets/{GUARD_ID}", read_token)
    refs = guard["conditions"]["ref_name"]
    exclusions = set(refs["exclude"])
    require(guard["enforcement"] == "active" and guard["target"] == "branch"
            and refs["include"] == ["~ALL"]
            and exclusions in (GUARD_EXCLUSIONS, GUARD_EXCLUSIONS | {OLD_DEST})
            and len(refs["exclude"]) == len(exclusions)
            and [rule["type"] for rule in guard["rules"]] == ["creation"],
            "New exact-ref window must be closed during qualification")
    for identifier, expected in PROTECTED_RULE_DIGESTS.items():
        observed = api(f"/repos/{NOOR}/rulesets/{identifier}", read_token)
        require(digest(canonical({k: observed[k] for k in RULE_FIELDS})) == expected,
                "Frozen protections or required CI drifted")
    with tempfile.TemporaryDirectory(prefix="noor-guarded-qualify-") as tmp:
        root = Path(tmp)
        ensure_no_drift(read_target(root))
        repo = checkout_candidate(root, read_token)
        install_policy(repo)
        ledger = root / "ledger"
        ledger.mkdir()
        git(ledger, "init", "--quiet")
        git(ledger, "remote", "add", "origin", LEDGER_REMOTE)
        head = ledger_ref(ledger)
        require(all(not path_exists(ledger, head, path) for path in (RESERVATION, OUTCOME)),
                "An existing attempt must be reconciled")
        scripts = repo / SCRIPT_PATH
        rejected = run([str(scripts / "publish-once.sh")], repo, check=False)
        require(rejected.returncode != 0 and b"active.gate is unavailable" in rejected.stderr,
                "Publisher must refuse a missing gate")
        ensure_no_drift(read_target(repo))
    print(f"Qualified exact source {OBJECT}, Policy-v6 installation and missing-gate refusal; no remote writes.")


def main():
    if sys.argv[1:] == ["qualify"]:
        qualify(os.environ["GH_READ_TOKEN"])
        return
    run_id, sha = context()
    if sys.argv[1] == "prepare":
        read_token = os.environ["GH_READ_TOKEN"]
        verify_target_metadata(read_token)
        with tempfile.TemporaryDirectory(prefix="noor-n2-preflight-") as temp:
            root = Path(temp)
            ensure_no_drift(read_target(root))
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
