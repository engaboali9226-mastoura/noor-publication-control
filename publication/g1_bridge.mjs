// Payload protection for the existing two-job synthetic G1 bridge.
// Provider readback supplies the job/check records and the public key annotation.
import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';

const DOMAIN = 'NOOR-G1-BRIDGE-V1';
const ROLES = Object.freeze({
  verifier: 'G1 synthetic verifier',
  writer: 'G1 ledger writer',
});
const PHASES = Object.freeze([
  ['writer', 'READY', 180],
  ['verifier', 'RESERVE', 180],
  ['writer', 'RESERVED', 180],
  ['verifier', 'TERMINAL', 60],
  ['writer', 'RECORDED', 60],
]);

const oid = value => typeof value === 'string' && /^[0-9a-f]{40}$/.test(value);
const hex = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const canonical = value => JSON.stringify(value);
const hash = value => createHash('sha256').update(value).digest();

function require(condition) {
  if (!condition) throw new Error('G1 bridge rejected');
}

export function makeJobKey() {
  const { privateKey, publicKey } = generateKeyPairSync('x25519');
  return { privateKey, publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
}

function keyContext(scope, role, key) {
  return [DOMAIN, scope.repository, scope.workflow, scope.sha, scope.run, 1, scope.nonce, role, key];
}

export function jobKeyAnnouncement(scope, role, key) {
  require(scope.repository === 1489897682 && positive(scope.workflow) && oid(scope.sha)
    && positive(scope.run) && scope.attempt === 1 && hex(scope.nonce) && role in ROLES
    && typeof key === 'string' && /^[A-Za-z0-9_-]{59}$/.test(key));
  return canonical(keyContext(scope, role, key));
}

export function requireDispatcher(run) {
  require(run.workflow_id === 473236116 && run.path === '.github/workflows/transport-review.yml'
    && run.event === 'workflow_dispatch' && run.run_attempt === 1);
  for (const actor of [run.actor, run.triggering_actor]) {
    require(actor?.id === 366986751 && actor.login === 'noor-workflow-dispatcher[bot]' && actor.type === 'Bot');
  }
}

export function peerJobKey(scope, role, run, jobs, response) {
  require(Array.isArray(jobs) && jobs.length === 2
    && Object.values(ROLES).every(name => jobs.filter(job => job.name === name).length === 1));
  requireDispatcher(run);
  require(run.id === scope.run && run.workflow_id === scope.workflow && run.run_attempt === 1
    && run.head_sha === scope.sha && run.head_branch === 'main'
    && run.repository?.id === scope.repository && run.head_repository?.id === scope.repository);
  const job = jobs.find(item => item.name === ROLES[role]);
  const checkUrl = 'https://api.github.com/repos/engaboali9226-mastoura/noor-publication-control/check-runs/';
  require(job && positive(job.id) && job.run_id === scope.run && job.head_sha === scope.sha
    && positive(response.checkRun?.id) && response.url === checkUrl + response.checkRun.id
    && job.check_run_url === response.url && response.checkRun?.app?.slug === 'github-actions'
    && positive(run.check_suite_id) && response.checkRun?.check_suite?.id === run.check_suite_id
    && response.checkRun?.head_sha === scope.sha && response.checkRun?.name === job.name
    && Array.isArray(response.annotations) && response.complete === true
    && response.annotations.length <= 20);
  const matches = response.annotations.filter(row => row.title === DOMAIN);
  require(matches.length === 1 && typeof matches[0].message === 'string' && matches[0].message.length <= 512);
  const raw = matches[0].message;
  const fields = JSON.parse(raw);
  require(Array.isArray(fields) && fields.length === 9 && raw === jobKeyAnnouncement(scope, role, fields[8]));
  return fields[8];
}

export function checkedArtifact(scope, sequence, artifacts, archive) {
  require(Number.isInteger(sequence) && sequence >= 0 && sequence < PHASES.length
    && Array.isArray(artifacts) && artifacts.length === 1 && Buffer.isBuffer(archive)
    && archive.length > 0 && archive.length <= 4096);
  const [item] = artifacts;
  require(item.name === `g1-bridge-${scope.run}-${sequence}`
    && positive(item.id) && item.expired === false && item.size_in_bytes === archive.length
    && item.digest === `sha256:${hash(archive).toString('hex')}`
    && item.workflow_run?.id === scope.run && item.workflow_run?.head_sha === scope.sha
    && item.workflow_run?.head_branch === 'main'
    && item.workflow_run?.repository_id === scope.repository
    && item.workflow_run?.head_repository_id === scope.repository);
}

function validatePayload(phase, value) {
  require(Array.isArray(value));
  if (phase === 'READY') require(value.length === 0);
  if (phase === 'RESERVE') require(value.length === 1 && hex(value[0]));
  if (phase === 'RESERVED' || phase === 'RECORDED') require(value.length === 1 && oid(value[0]));
  if (phase === 'TERMINAL') {
    require(value.length === 2 && oid(value[0]) && ['completed', 'failed'].includes(value[1]));
  }
}

export class Bridge {
  constructor(scope, role, own, peer, expires) {
    const other = role === 'writer' ? 'verifier' : 'writer';
    jobKeyAnnouncement(scope, role, own.publicKey);
    jobKeyAnnouncement(scope, other, peer);
    require(own.publicKey !== peer && positive(expires));
    const peerKey = createPublicKey({ key: Buffer.from(peer, 'base64url'), type: 'spki', format: 'der' });
    require(peerKey.asymmetricKeyType === 'x25519');
    const context = canonical(keyContext(scope, 'writer', role === 'writer' ? own.publicKey : peer).concat(
      role === 'verifier' ? own.publicKey : peer, expires,
    ));
    const shared = diffieHellman({ privateKey: own.privateKey, publicKey: peerKey });
    this.key = Buffer.from(hkdfSync('sha256', shared, hash(context), Buffer.from(DOMAIN), 32));
    this.context = hash(context).toString('hex');
    this.role = role;
    this.sequence = 0;
    this.expires = expires;
    this.failed = false;
  }

  seal(phase, payload, now, deadline) {
    require(!this.failed);
    this.failed = true;
    const [sender, next, maximum] = PHASES[this.sequence] ?? [];
    require(sender === this.role && phase === next && positive(now) && positive(deadline)
      && now < deadline && deadline <= Math.min(now + maximum, this.expires));
    if (phase === 'RESERVED' || phase === 'RECORDED') {
      require(deadline === this.requestDeadline);
    }
    validatePayload(phase, payload);
    const header = [DOMAIN, this.context, this.sequence, sender, phase, now, deadline];
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(Buffer.from(canonical(header)));
    const body = Buffer.concat([cipher.update(canonical(payload), 'ascii'), cipher.final()]);
    if (phase === 'RESERVE' || phase === 'TERMINAL') {
      this.requestDeadline = deadline;
    }
    this.sequence++;
    this.failed = false;
    return canonical([header, iv.toString('hex'), body.toString('hex'), cipher.getAuthTag().toString('hex')]);
  }

  open(raw, now) {
    require(!this.failed);
    this.failed = true;
    require(typeof raw === 'string' && raw.length <= 1024 && positive(now));
    const frame = JSON.parse(raw);
    require(Array.isArray(frame) && frame.length === 4 && raw === canonical(frame));
    const [header, iv, body, tag] = frame;
    const [sender, phase, maximum] = PHASES[this.sequence] ?? [];
    require(Array.isArray(header) && header.length === 7);
    const [, , , , , opened, deadline] = header;
    if (phase === 'RESERVED' || phase === 'RECORDED') {
      require(deadline === this.requestDeadline);
    }
    require(sender && sender !== this.role && positive(opened) && positive(deadline)
      && opened <= now && now < deadline && deadline <= Math.min(opened + maximum, this.expires)
      && canonical(header) === canonical([DOMAIN, this.context, this.sequence, sender, phase, opened, deadline])
      && typeof iv === 'string' && /^[a-f0-9]{24}$/.test(iv)
      && typeof tag === 'string' && /^[a-f0-9]{32}$/.test(tag)
      && typeof body === 'string' && /^(?:[a-f0-9]{2}){1,128}$/.test(body));
    const cipher = createDecipheriv('aes-256-gcm', this.key, Buffer.from(iv, 'hex'));
    cipher.setAAD(Buffer.from(canonical(header)));
    cipher.setAuthTag(Buffer.from(tag, 'hex'));
    const bytes = Buffer.concat([cipher.update(Buffer.from(body, 'hex')), cipher.final()]).toString('ascii');
    const payload = JSON.parse(bytes);
    require(bytes === canonical(payload));
    validatePayload(phase, payload);
    if (phase === 'RESERVE' || phase === 'TERMINAL') {
      this.requestDeadline = deadline;
    }
    this.sequence++;
    this.failed = false;
    return { phase, payload, deadline };
  }
}
