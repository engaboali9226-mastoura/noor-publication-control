import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { Bridge, checkedArtifact, jobKeyAnnouncement, makeJobKey, peerJobKey } from './g1_bridge.mjs';

const scope = { repository: 1489897682, workflow: 473236116, sha: 'a'.repeat(40),
  run: 123, attempt: 1, nonce: 'b'.repeat(64) };

function pair() {
  const writer = makeJobKey(), verifier = makeJobKey();
  return {
    writer: new Bridge(scope, 'writer', writer, verifier.publicKey, 3600),
    verifier: new Bridge(scope, 'verifier', verifier, writer.publicKey, 3600),
  };
}

test('absolute ACK deadlines', () => {
  const binding = 'c'.repeat(64);
  const reserved = ['1'.repeat(40)];
  for (const terminal of [false, true]) {
    for (const mode of ['valid', 'reset', 'late', 'peer-reset', 'expired-send']) {
      const { writer, verifier } = pair();
      verifier.open(writer.seal('READY', [], 100, 280), 101);
      writer.open(verifier.seal('RESERVE', [binding], 102, 282), 103);
      if (terminal) {
        verifier.open(writer.seal('RESERVED', reserved, 104, 282), 105);
        writer.open(verifier.seal('TERMINAL', [...reserved, 'completed'], 106, 166), 107);
      }
      const phase = terminal ? 'RECORDED' : 'RESERVED';
      const data = terminal ? ['2'.repeat(40)] : reserved;
      const end = terminal ? 166 : 282;
      const send = (time, limit) => writer.seal(phase, data, time, limit);
      if (mode === 'reset') {
        assert.throws(() => send(end - 2, end + 1));
      } else if (mode === 'expired-send') {
        assert.throws(() => send(end, end));
      } else if (mode === 'peer-reset') {
        // Simulate an authenticated peer that renewed its local window.
        writer.requestDeadline = end + 1;
        const raw = send(end - 2, end + 1);
        assert.throws(() => verifier.open(raw, end - 1));
      } else {
        const raw = send(end - 2, end);
        assert.ok(!raw.includes(binding));
        if (mode === 'late') assert.throws(() => verifier.open(raw, end + 1));
        else assert.deepEqual(verifier.open(raw, end - 1), { phase, payload: data, deadline: end });
      }
    }
  }
});

test('wrong producer key, expired envelope, edits and replay are terminal', () => {
  {
    const { writer, verifier } = pair();
    const outsider = makeJobKey();
    const forged = new Bridge(scope, 'writer', outsider, makeJobKey().publicKey, 3600);
    const raw = writer.seal('READY', [], 100, 150);
    assert.throws(() => verifier.open(forged.seal('READY', [], 100, 150), 101));
    assert.throws(() => verifier.open(raw, 101));
  }
  {
    const { writer, verifier } = pair();
    const raw = writer.seal('READY', [], 100, 150);
    assert.throws(() => verifier.open(raw, 150));
  }
  {
    const { writer, verifier } = pair();
    const raw = writer.seal('READY', [], 100, 150);
    const edited = JSON.parse(raw);
    edited[2] = edited[2].replace(/^../, edited[2].startsWith('00') ? '11' : '00');
    assert.throws(() => verifier.open(JSON.stringify(edited), 101));
  }
  {
    const { writer, verifier } = pair();
    const raw = writer.seal('READY', [], 100, 150);
    verifier.open(raw, 101);
    assert.throws(() => verifier.open(raw, 102));
    assert.throws(() => verifier.seal('RESERVE', ['c'.repeat(64)], 102, 180));
  }
});

function providerFixture() {
  const bot = { id: 366986751, login: 'noor-workflow-dispatcher[bot]', type: 'Bot' };
  const { publicKey } = makeJobKey();
  const check = 'https://api.github.com/repos/engaboali9226-mastoura/noor-publication-control/check-runs/18';
  const run = { id: 123, workflow_id: 473236116, run_attempt: 1, head_sha: scope.sha,
    head_branch: 'main', repository: { id: scope.repository }, head_repository: { id: scope.repository },
    event: 'workflow_dispatch', path: '.github/workflows/transport-review.yml',
    actor: bot, triggering_actor: bot, check_suite_id: 50 };
  const jobs = [{ name: 'G1 synthetic verifier' }, { id: 19, name: 'G1 ledger writer',
    run_id: 123, head_sha: scope.sha, check_run_url: check }];
  const annotation = { title: 'NOOR-G1-BRIDGE-V1', message: jobKeyAnnouncement(scope, 'writer', publicKey) };
  const response = { url: check, checkRun: { id: 18, name: 'G1 ledger writer', app: { slug: 'github-actions' },
    head_sha: scope.sha, check_suite: { id: 50 } }, annotations: [annotation], complete: true };
  return { run, jobs, response, publicKey, check, annotation, bot };
}

test('synthetic dispatcher provenance', () => {
  const { run, jobs, response, publicKey, bot } = providerFixture();
  assert.equal(peerJobKey(scope, 'writer', run, jobs, response), publicKey);
  for (const change of [
    { actor: { ...bot, id: 292347489 } }, { triggering_actor: { ...bot, id: 292347489 } },
    { actor: { ...bot, login: 'other[bot]' } }, { triggering_actor: null },
    { workflow_id: 473134915 }, { path: '.github/workflows/dispatcher-identity.yml' },
    { run_attempt: 2 }, { head_sha: 'f'.repeat(40) }, { head_branch: 'other' },
  ]) assert.throws(() => peerJobKey(scope, 'writer', { ...run, ...change }, jobs, response));
});

test('provider job, run, check suite and unique annotation are all bound', () => {
  const { run, jobs, response, publicKey, check, annotation } = providerFixture();
  assert.equal(peerJobKey(scope, 'writer', run, jobs, response), publicKey);
  assert.throws(() => peerJobKey(scope, 'writer', { ...run, run_attempt: 2 }, jobs, response));
  assert.throws(() => peerJobKey(scope, 'writer', run, jobs, { ...response, url: check + '0' }));
  assert.throws(() => peerJobKey(scope, 'writer', run, jobs, { ...response, annotations: [annotation, annotation] }));
});

test('artifact digest and exact current run are required, duplicates rejected', () => {
  const bytes = Buffer.from('encrypted fixture');
  const item = { id: 12, name: 'g1-bridge-123-0', expired: false, size_in_bytes: bytes.length,
    digest: 'sha256:' + createHash('sha256').update(bytes).digest('hex'),
    workflow_run: { id: 123, head_sha: scope.sha, head_branch: 'main',
      repository_id: scope.repository, head_repository_id: scope.repository } };
  checkedArtifact(scope, 0, [item], bytes);
  assert.throws(() => checkedArtifact(scope, 0, [item, item], bytes));
  assert.throws(() => checkedArtifact(scope, 0, [item], Buffer.alloc(bytes.length)));
});
