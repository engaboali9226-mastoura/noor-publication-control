import assert from 'node:assert/strict';
import { createHash, createPrivateKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { Bridge, checkedArtifact, jobKeyAnnouncement, makeJobKey, peerJobKey, requireDispatcher } from './g1_bridge.mjs';

const env = process.env;
const role = env.ROLE;
const peer = role === 'writer' ? 'verifier' : 'writer';
const root = 'https://api.github.com/repos/engaboali9226-mastoura/noor-publication-control';
const runId = Number(env.GITHUB_RUN_ID);
const base = root + '/actions/runs/' + runId;
const file = env.RUNNER_TEMP + '/transport.json';
const now = () => Math.floor(Date.now() / 1000);
async function get(url) {
  const response = await fetch(url, {
    headers: { Authorization: 'Bearer ' + env.GH_TOKEN },
    redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  assert.ok(response.ok && !response.headers.has('link'));
  return response.json();
}
const run = await get(base);
const history = await get(root + "/actions/workflows/transport-review.yml/runs?event=workflow_dispatch");
assert.equal(history.total_count, 1);
assert.equal(history.workflow_runs[0].id, runId);
const start = Date.parse(run.created_at) / 1000;
const expires = start + 300;
const scope = { repository: run.repository.id, workflow: run.workflow_id, sha: env.GITHUB_SHA,
  run: runId, attempt: Number(env.GITHUB_RUN_ATTEMPT),
  nonce: createHash('sha256').update(runId + ':' + env.GITHUB_SHA).digest('hex') };
requireDispatcher(run);
assert.equal(scope.repository, 1489897682);
assert.equal(run.id, runId);
assert.match(env.LAUNCHER, /^[1-9][0-9]{0,15}$/);
const launcher = await get(root + '/actions/runs/' + env.LAUNCHER);
assert.equal(String(launcher.id), env.LAUNCHER);
assert.equal(launcher.path, '.github/workflows/launch-transport-review.yml');
const source = await get(root + '/actions/workflows/launch-transport-review.yml');
assert.equal(launcher.workflow_id, source.id);
assert.equal(source.path, launcher.path);
assert.equal(source.state, 'active');
assert.equal(launcher.event, 'workflow_dispatch');
assert.equal(launcher.run_attempt, 1);
assert.equal(launcher.head_branch, 'main');
assert.equal(launcher.head_sha, scope.sha);
assert.equal(launcher.display_title, 'Launch transport ' + scope.sha);
assert.ok(launcher.status === 'in_progress' || launcher.conclusion === 'success');
assert.equal(launcher.repository.id, scope.repository);
assert.equal(launcher.head_repository.id, scope.repository);
assert.ok(Date.parse(launcher.created_at) <= Date.parse(run.created_at));
for (const owner of [launcher.actor, launcher.triggering_actor]) {
  assert.equal(owner.id, 292347489);
  assert.equal(owner.login, 'engaboali9226-mastoura');
}
assert.equal(run.head_sha, scope.sha);
assert.equal(run.head_branch, 'main');
assert.ok(now() < expires);
const step = process.argv[2];
const save = state => writeFileSync(file, JSON.stringify(state), { mode: 0o600 });
if (step === 'announce') {
  const key = makeJobKey();
  save({ publicKey: key.publicKey, pem: key.privateKey.export({ type: 'pkcs8', format: 'pem' }), ready: Date.now() });
  console.log('::notice title=NOOR-G1-BRIDGE-V1::' + jobKeyAnnouncement(scope, role, key.publicKey));
  process.exit(0);
}
const state = JSON.parse(readFileSync(file));
async function poll(limit, read) {
  while (now() < limit) {
    const result = await read();
    assert.ok(now() < limit);
    if (result) return result;
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
  throw Error('transport deadline exceeded');
}
if (step === 'bind') {
  state.peer = await poll(Math.min(expires, Math.floor(state.ready / 1000) + 90), async () => {
    const { jobs, total_count } = await get(base + '/attempts/1/jobs');
    assert.equal(total_count, jobs.length);
    if (jobs.length < 2) return;
    const job = jobs.find(j => j.name === (peer === 'writer' ? 'G1 ledger writer' : 'G1 synthetic verifier'));
    if (!job?.check_run_url) return;
    const url = job.check_run_url;
    assert.ok(/^https:\/\/api\.github\.com\/repos\/engaboali9226-mastoura\/noor-publication-control\/check-runs\/\d+$/.test(url));
    const checkRun = await get(url);
    const annotations = await get(url + '/annotations');
    if (!annotations.some(a => a.title === 'NOOR-G1-BRIDGE-V1')) return;
    const key = peerJobKey(scope, peer, run, jobs, { url, checkRun, annotations, complete: true });
    console.log(JSON.stringify({ runId, peerJob: job.id, check: checkRun.id,
      scheduledMs: Date.parse(job.started_at) - start * 1000, readyMs: state.ready - start * 1000,
      annotationWaitMs: Date.now() - state.ready }));
    return key;
  });
  save(state);
  process.exit(0);
}
const bridge = new Bridge(scope, role, { publicKey: state.publicKey, privateKey: createPrivateKey(state.pem) }, state.peer, expires);
bridge.sequence = state.sequence ?? 0;
bridge.requestDeadline = state.deadline;
const i = bridge.sequence;
const phases = ['READY', 'RESERVE', 'RESERVED', 'TERMINAL', 'RECORDED'];
const data = [[], ['c'.repeat(64)], ['1'.repeat(40)], ['1'.repeat(40), 'completed'], ['2'.repeat(40)]];
const ack = i === 2 || i === 4;
const name = 'g1-bridge-' + runId + '-' + i;
if (step === 'send') {
  const time = now();
  const limit = ack ? state.deadline : Math.min(expires, time + (i === 3 ? 60 : 180));
  state.sent = Date.now();
  writeFileSync('frame', bridge.seal(phases[i], data[i], time, limit));
  console.log(JSON.stringify({ i, sent: state.sent, limit }));
} else {
  assert.equal(step, 'receive');
  const limit = ack ? state.deadline : Math.min(expires, now() + (i === 3 ? 60 : 180));
  const items = await poll(limit, async () => {
    const page = await get(base + '/artifacts?name=' + name);
    if (!page.total_count) return;
    assert.equal(page.total_count, 1);
    return page.artifacts;
  });
  assert.ok(Number.isSafeInteger(items[0].id) && items[0].id > 0);
  const response = await fetch(root + '/actions/artifacts/' + items[0].id + '/zip', {
    headers: { Authorization: 'Bearer ' + env.GH_TOKEN }, signal: AbortSignal.timeout(5000) });
  assert.ok(response.ok);
  const zip = Buffer.from(await response.arrayBuffer());
  checkedArtifact(scope, i, items, zip);
  const archive = env.RUNNER_TEMP + '/signal.zip';
  writeFileSync(archive, zip);
  assert.equal(execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8' }), 'frame\n');
  const raw = execFileSync('unzip', ['-p', archive, 'frame'], { encoding: 'utf8', maxBuffer: 1024 });
  const message = bridge.open(raw, now());
  assert.deepEqual(message.payload, data[i]);
  console.log(JSON.stringify({ i, artifact: items[0].id, received: Date.now(),
    elapsedMs: Date.now() - (ack ? state.sent : state.ready), deadline: message.deadline }));
}
save({ ...state, sequence: bridge.sequence, deadline: bridge.requestDeadline });
