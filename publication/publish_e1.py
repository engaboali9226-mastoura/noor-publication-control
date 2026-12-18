"""One-use Policy-v6 publication for the pinned E1 candidate."""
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
QUALIFICATION_BASE = "108cb9be75cbd7cf4b152c045492714bd7dba383"
LEDGER = f"{OWNER}/noor-publication-ledger"
API = "https://api.github.com"
REMOTE = f"https://github.com/{NOOR}.git"
LEDGER_REMOTE = f"https://github.com/{LEDGER}.git"
BASE = "95fb55eb8c93b75a3bf7094971da7e401987aa22"
EXPECTED_REMOTE = "7871f0c76d10834b4bee1f8fc9ebf96b4f223d57"
EXPECTED_REMOTE_TREE = "ed8492a1068f866f1ffa25f7e572ab85091a7863"
OBJECT = "1650ba5273719cbd68b12677cf98f08fcec9a514"
TREE = "af442705a307f56343e15d14e8dd09e0c899cbfc"
DIFF = "a249a41a29069360f4d84b0b52d905dd451aee44a83e9339cbce85e35efd9b6f"
RAW_COMMIT_SHA256 = "944560e73422c64ce6a04cd93cc1395a9a57988c64d464991a203bfbf74230dc"
PRODUCT = "refs/heads/product/noor-personal-mvp"
DEST = "refs/heads/pub/7871f0c76d10"
SOURCE = "refs/heads/local/e1"
OP = "UPDATE_NON_PROTECTED_BRANCH_FAST_FORWARD"
BOT = "noor-workflow-dispatcher[bot]"
ENV_ID = 30134858517
OWNER_ID = 292347489
PUBLISHER_APP_ID = 6133944
GUARD_ID = 28850487
FREEZE_ID = 28172272
PROTECTED_RULE_DIGESTS = {
    28172272: "2abe0083d1a63591ebf0ae1c0c47a3f87e65dcd35189b5619a85fc2a09b1a518",
    20030660: "348e665d4c465ea4d5d89d6d809563df2f5d3c19deea6c55586af7bd5ddb0de7",
    28172294: "9237f1d6e6e4433f5711952038f144addcac2b29613c0b327b442169aa30007e",
    28851109: "41b85ee563ff7f193ca566e515a444d3dd8e172f8f7c4f54b55328858277177a",
}
PROTECTED_RULE_TARGETS = {
    28172272: "branch",
    20030660: "branch",
    28172294: "tag",
    28851109: "branch",
}
RULE_FIELDS = ("id", "target", "enforcement", "conditions", "rules")
GUARD_EXCLUSIONS = set(['refs/heads/review/r386-supabase-integration', 'refs/heads/refs/heads/work/save-reliability', 'refs/heads/work/save-reliability', 'refs/heads/work/r410-durable-save', 'refs/heads/work/r410-durable-save-clean', 'refs/heads/work/n2-ci-recovery-20261213'])
LEDGER_BASE = "94e3cb6034eb48d4daf9f7cb85ccd63dabfceac7"
KEY = "e1-ci-01-1650ba527371.json"
RESERVATION = f"reservations/{KEY}"
OUTCOME = f"outcomes/{KEY}"
SCRIPT_PATH = "etc/noor-publication/scripts"
HOOK_SHA256 = "879caada86842c9d55bd22eec1c5eea0991ea8a164d158f89db32f21940946ed"
TEST_PATH = "apps/web/tests/noor-r296-compact-reconnect.spec.ts"
CONTRACT = {
    "target": NOOR, "repo_id": 1284723703, "base": BASE, "base_ref": PRODUCT,
    "object": OBJECT, "tree": TREE, "expected_remote_tree": EXPECTED_REMOTE_TREE,
    "diff_sha256": DIFF, "ref": DEST, "pull_request": 330,
    "source_ref": SOURCE, "operation": OP, "expected_remote": EXPECTED_REMOTE,
    "raw_commit_sha256": RAW_COMMIT_SHA256, "policy_source": BASE, "review_environment": ENV_ID, "attempt": 1,
}
EVIDENCE_COMMENT = 7854927668
HISTORICAL_WINDOWS = {29354476, 29355101, 29355801, 29127735, 29129528, 29147172,
                      29166704, 29144390, 29384935, 29423302, 29319210,
                      29939189, 29939453, 29944052}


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
    require(refs == {PRODUCT: BASE, DEST: EXPECTED_REMOTE}, "Product base or PR head drifted")


def verify_target_metadata(read_token):
    repo = api(f"/repos/{NOOR}", read_token)
    require(repo["id"] == CONTRACT["repo_id"] and repo["full_name"] == NOOR
            and repo["clone_url"] == REMOTE and not repo["archived"], "Repository identity mismatch")
    pr = api(f"/repos/{NOOR}/pulls/330", read_token)
    require(pr["state"] == "open" and pr["draft"] and not pr["merged"]
            and pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == repo["id"]
            and pr["head"]["sha"] == EXPECTED_REMOTE and pr["base"]["sha"] == BASE
            and "refs/heads/" + pr["head"]["ref"] == DEST
            and "refs/heads/" + pr["base"]["ref"] == PRODUCT, "PR #330 identity or state drifted")


def issue_body(comment_id, read_token):
    item = api(f"/repos/{NOOR}/issues/comments/{comment_id}", read_token)
    require(item["id"] == comment_id and item["issue_url"] == f"{API}/repos/{NOOR}/issues/321",
            "Unexpected evidence source")
    return item["body"]


def blocks(text, kind):
    return re.findall(r"^```" + kind + r"\n([\s\S]*?)^```$", text, re.MULTILINE)


def read_evidence(read_token):
    body = issue_body(EVIDENCE_COMMENT, read_token)
    patches, raws = blocks(body, "diff"), blocks(body, "text")
    require(len(patches) == len(raws) == 1, "Missing exact correction evidence")
    patch = patches[0].encode()
    raw = base64.b64decode(raws[0].rstrip("\n"), validate=True)
    require(digest(patch) == DIFF and digest(raw) == RAW_COMMIT_SHA256, "Pinned correction evidence changed")
    return patch, raw


def reconstruct(repo, patch, raw):
    require(digest(patch) == DIFF and digest(raw) == RAW_COMMIT_SHA256, "Unpinned reconstruction bytes")
    headers = raw.split(b"\n\n", 1)[0].splitlines()
    require(len(headers) == 4 and headers[:2] == [f"tree {TREE}".encode(), f"parent {EXPECTED_REMOTE}".encode()]
            and headers[2].startswith(b"author Codex <codex@users.noreply.github.com> ")
            and headers[3].startswith(b"committer Codex <codex@users.noreply.github.com> "),
            "Unexpected candidate ancestry or identity")
    git(repo, "apply", "--cached", "--check", "-", data=patch)
    git(repo, "apply", "--cached", "-", data=patch)
    require(git(repo, "write-tree").decode().strip() == TREE, "Candidate tree drift")
    actual = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", data=raw).decode().strip()
    require(actual == OBJECT and git(repo, "cat-file", "commit", OBJECT) == raw, "Candidate object drift")
    require(git(repo, "diff", "--name-only", EXPECTED_REMOTE, OBJECT).decode().splitlines() == [TEST_PATH],
            "Correction touches a path outside R296")
    git(repo, "diff", "--check", EXPECTED_REMOTE, OBJECT)


def checkout_candidate(root, read_token):
    repo = root / "candidate"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "remote", "add", "origin", REMOTE)
    git(repo, "remote", "set-url", "--push", "origin", "no_push://noor-personal-dev")
    git(repo, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", BASE, EXPECTED_REMOTE)
    require(git(repo, "rev-parse", EXPECTED_REMOTE + "^{tree}").decode().strip() == EXPECTED_REMOTE_TREE,
            "Fetched wrong PR head tree")
    git(repo, "checkout", "--quiet", "--detach", EXPECTED_REMOTE)
    reconstruct(repo, *read_evidence(read_token))
    git(repo, "reset", "--quiet", "--mixed", BASE)
    git(repo, "update-ref", SOURCE, OBJECT)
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
    return f"APPROVE NOOR E1-CI-01 {digest(canonical(contract))} PUBLISHER-ONLY {PUBLISHER_APP_ID}"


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
    rules = api(f"/repos/{NOOR}/rulesets?per_page=100", token)
    permanent_ids = {GUARD_ID, *PROTECTED_RULE_DIGESTS}
    active_ids = {rule["id"] for rule in rules if rule["enforcement"] != "disabled"}
    integrity_ids = active_ids - permanent_ids - {window_id}
    require(len(rules) < 100 and permanent_ids | {window_id} <= active_ids and len(integrity_ids) == 1
            and not integrity_ids.intersection(HISTORICAL_WINDOWS), "Unexpected update window ruleset inventory")
    integrity_id = next(iter(integrity_ids))
    ids = (GUARD_ID, window_id, integrity_id, *PROTECTED_RULE_DIGESTS)
    guard, window, integrity, *protected_rules = (api(f"/repos/{NOOR}/rulesets/{rule}", token) for rule in ids)
    expected_targets = ("branch", "branch", "branch", *(PROTECTED_RULE_TARGETS[identifier]
                                                        for identifier in PROTECTED_RULE_DIGESTS))
    for evidence, identifier, target in zip((guard, window, integrity, *protected_rules), ids, expected_targets):
        require(evidence["id"] == identifier and evidence["enforcement"] == "active"
                and evidence["target"] == target, f"Missing active {target} ruleset revision for {identifier}")
        rule_epoch(evidence["updated_at"])
    for permanent in (guard, integrity, *protected_rules):
        require(permanent.get("bypass_actors", []) == [], "Unexpected permanent-rule bypass")
    guard_refs = guard["conditions"]["ref_name"]
    require(guard_refs["include"] == ["~ALL"] and sorted(guard_refs["exclude"]) == sorted(GUARD_EXCLUSIONS)
            and guard["rules"] == [{"type": "creation"}], "Creation guard is not closed")
    exact_ref = {"include": [DEST], "exclude": []}
    require(window["conditions"]["ref_name"] == exact_ref and window["rules"] == [{"type": "update"}],
            "Window does not restrict only updates to the exact ref")
    require(integrity["conditions"]["ref_name"] == exact_ref
            and sorted(integrity["rules"], key=lambda rule: rule["type"])
            == [{"type": "deletion"}, {"type": "non_fast_forward"}],
            "Companion does not block deletion and non-fast-forward updates")
    expected_actor = {"actor_id": PUBLISHER_APP_ID, "actor_type": "Integration", "bypass_mode": "always"}
    if "bypass_actors" in window:
        require(window["bypass_actors"] == [expected_actor], "Wrong exception actor")
    # The owner must inspect both actor lists in the admin UI. The App's read view may omit them.
    freeze = next(rule for rule in protected_rules if rule["id"] == FREEZE_ID)
    for protected in protected_rules:
        projection = {key: protected[key] for key in RULE_FIELDS}
        if protected["id"] == FREEZE_ID:
            condition = protected["conditions"]["ref_name"]
            require(condition["exclude"].count(DEST) == 1, "Expected one exact freeze exclusion")
            projection["conditions"] = {"ref_name": {**condition, "exclude": [
                ref for ref in condition["exclude"] if ref != DEST
            ]}}
        require(digest(canonical(projection)) == PROTECTED_RULE_DIGESTS[protected["id"]],
                "Frozen protections or required CI drifted")
    created = rule_epoch(window["created_at"])
    freeze_updated = rule_epoch(freeze["updated_at"])
    require(max(created, rule_epoch(integrity["created_at"])) <= freeze_updated,
            "Both exact rules must precede the freeze exception")
    revision = digest(canonical([{key: evidence[key] for key in (*RULE_FIELDS, "created_at", "updated_at")}
                                 for evidence in (guard, window, integrity, *protected_rules)]))
    return revision, created + 3600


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
                and (path != OUTCOME or RESERVATION in seen), "Unexpected event in the E1 ledger history")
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
    run_id, control_sha = context()
    expected = manifest(contract["window_rule_id"], run_id, control_sha, contract["nonce"], contract["expires_at"], contract["window_rules_sha256"])
    require(contract == expected, "Manifest drift")
    review = api(f"/repos/{CONTROL}/actions/runs/{run_id}/approvals", read_token)
    verify_approval(contract, review, int(time.time()))
    scoped_token(publisher_token, NOOR)
    scoped_token(writer_token, LEDGER)
    verify_target_metadata(read_token)
    with tempfile.TemporaryDirectory(prefix="noor-e1-") as temp:
        root = Path(temp)
        repo = checkout_candidate(root, read_token)
        ensure_no_drift(read_target(repo))
        verify_window(contract, publisher_token, publisher_app_id)
        scripts = repo / SCRIPT_PATH
        install_policy(repo)
        run([str(scripts / "generate-gate.sh"), "--operation", OP, "--source-ref", SOURCE,
             "--source-object", OBJECT, "--destination-ref", DEST, "--required-remote-object", EXPECTED_REMOTE,
             "--authority-id", f"E1-CI-01-RUN-{run_id}", "--nonce", contract["nonce"],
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
            and not path_exists(ledger, head, OUTCOME), "Ledger baseline drift or existing E1 record")


def qualify_closed_window(read_token):
    require(api(f"/repos/{CONTROL}/branches/main", read_token)["commit"]["sha"] == QUALIFICATION_BASE,
            "Control main moved since qualification was prepared")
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
    with tempfile.TemporaryDirectory(prefix="noor-e1-review-") as temp:
        root = Path(temp)
        ensure_no_drift(read_target(root))
        check_ledger_available(root)
        candidate = checkout_candidate(root, read_token)
        install_policy(candidate)
        ensure_no_drift(read_target(root))
    print("Closed-window E1 identity, refs, ledger, rules and pinned hook verified.")


def main():
    if sys.argv[1] == "qualify":
        qualify_closed_window(os.environ["GH_READ_TOKEN"])
        return
    run_id, sha = context()
    read_token = os.environ["GH_READ_TOKEN"]
    control_main = api(f"/repos/{CONTROL}/branches/main", read_token)["commit"]["sha"]
    require(control_main == sha, "Control main drifted from this run")
    if sys.argv[1] == "prepare":
        read_token = os.environ["GH_READ_TOKEN"]
        verify_target_metadata(read_token)
        with tempfile.TemporaryDirectory(prefix="noor-e1-preflight-") as temp:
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
            summary.write("Verify the Publisher-only update rule, the exact freeze exclusion and the no-bypass deletion/force-push companion in admin GitHub Settings. Compare the exact manifest. Paste this string in the GitHub environment approval comment after verifying both.\n\n")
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
