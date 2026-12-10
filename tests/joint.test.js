import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DUAL_DEVICE_ID,
  DUAL_EPISODE_ID,
  buildDualControllers,
  runSide,
  writeDualBundles,
} from '../fixtures/dual.js';
import { analyzeBundle } from '../src/case/analysis.js';
import { CaseStore } from '../src/case/store.js';
import { documentHash } from '../src/case/review.js';
import { main } from '../src/cli.js';
import { issueSideCredential } from '../src/side/issue.js';
import { auditSideCredential } from '../src/side/audit.js';
import { verifySideCredentialFile } from '../src/side/credential.js';
import { correlate } from '../src/joint/correlate.js';
import {
  auditJointCredential,
  issueJointCredential,
  previewJointCorrelation,
  verifyJointCredentialFile,
} from '../src/joint/review.js';

let directory;
let controllers;
let runs;

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-joint-tests-'));
  controllers = await buildDualControllers(join(directory, 'native'));
  runs = [runSide(controllers.main), runSide(controllers.guardV1), runSide(controllers.guardV2)];
});

after(async () => {
  await rm(directory, { recursive: true, force: true });
});

async function runCli(...args) {
  const output = [];
  const errors = [];
  const code = await main(args,
    { write: (chunk) => output.push(chunk) },
    { write: (chunk) => errors.push(chunk) });
  const stdout = output.join('');
  let json = null;
  try {
    json = JSON.parse(stdout);
  } catch {
    // Non-JSON output is asserted via code/stderr where relevant.
  }
  return { code, json, stdout, stderr: errors.join('') };
}

async function createScenario(name) {
  const base = await mkdtemp(join(directory, `${name}-`));
  const scenario = await writeDualBundles(base, controllers, runs);
  const root = join(base, 'cases');
  const credDir = join(base, 'credentials');
  const jointDir = join(base, 'joint');
  const store = new CaseStore(root);
  const cases = [
    ['dev009-main', scenario.directories.main],
    ['dev009-guard-b1', scenario.directories.guard1],
    ['dev009-guard-b2', scenario.directories.guard2],
    ['dev009-guard-partial', scenario.directories.partial],
    ['dev009-guard-slot', scenario.directories.slotMismatch],
  ];
  const analyses = {};
  for (const [caseId, bundle] of cases) {
    analyses[caseId] = await analyzeBundle(bundle);
    await store.register(analyses[caseId]);
  }
  await store.decide('dev009-main', 0, {
    id: 'main-e1', incident: 4, operator: 'monitor-main', action: 'accept', note: 'E1 见证完整',
  });
  await store.decide('dev009-main', 1, {
    id: 'main-e2', incident: 8, operator: 'monitor-main', action: 'accept', note: 'E2 见证完整',
  });
  await store.decide('dev009-guard-b1', 0, {
    id: 'guard-b1-e1', incident: 4, operator: 'monitor-guard', action: 'accept', note: '旧批次 E1',
  });
  await store.decide('dev009-guard-b2', 0, {
    id: 'guard-b2-e2', incident: 4, operator: 'monitor-guard', action: 'accept', note: '新映像批次 E2',
  });
  await store.decide('dev009-guard-partial', 0, {
    id: 'guard-partial-e1', incident: 4, operator: 'monitor-guard', action: 'hold', note: '采样缺口',
  });
  await store.decide('dev009-guard-slot', 0, {
    id: 'guard-slot-e1', incident: 4, operator: 'monitor-guard', action: 'hold', note: '映像身份缺失',
  });
  const specs = [
    ['main', 'dev009-main', 'main'],
    ['guard1', 'dev009-guard-b1', 'guard'],
    ['guard2', 'dev009-guard-b2', 'guard'],
    ['partial', 'dev009-guard-partial', 'guard'],
    ['slot', 'dev009-guard-slot', 'guard'],
  ];
  const paths = {};
  const receipts = {};
  for (const [key, caseId, side] of specs) {
    const destination = join(credDir, `${key}.json`);
    receipts[key] = await issueSideCredential({
      root, caseId, destination, side,
      deviceId: DUAL_DEVICE_ID, episodeId: DUAL_EPISODE_ID,
      issuer: `crew-${key}`, note: `${key} 本侧凭证说明`,
    });
    paths[key] = destination;
  }
  return { base, root, credDir, jointDir, ...scenario.directories, paths, receipts, analyses };
}

function node(overrides) {
  return {
    role: 'main',
    ordinal: 0,
    credentialSha256: 'm'.repeat(64),
    caseId: 'main-case',
    sequence: 1,
    code: 'over-temperature',
    channel: 'thermal',
    tick: '10000',
    timeMs: '10000',
    recoverySequence: 2,
    recoveryTick: '10010',
    recoveryTimeMs: '10010',
    outcome: 'verified-event',
    readiness: 'eligible',
    readinessReasons: [],
    decisionAction: 'accept',
    decisionOperator: 'op',
    ...overrides,
  };
}

function view(role, nodes, ordinal = 0) {
  return {
    ordinal,
    role,
    credentialSha256: `${role === 'main' ? 'm' : 'g'}${String(ordinal).padStart(63, '0')}`,
    caseId: `${role}-case-${ordinal}`,
    deviceId: DUAL_DEVICE_ID,
    episodeId: DUAL_EPISODE_ID,
    tickHz: 1000,
    nodes,
  };
}

test('两侧良性模拟各自把运行地址归到本侧真实函数，侧凭证可独立签发与离线核验', async () => {
  const work = await createScenario('side-credential');
  const mainAnalysis = work.analyses['dev009-main'];
  assert.deepEqual(mainAnalysis.incidents.map((i) => i.sequence), [4, 8]);
  assert.deepEqual(mainAnalysis.incidents.map((i) =>
    i.evidence.map((p) => p.symbol)), [['main_thermal_guard', 'main_thermal_guard'],
    ['main_thermal_guard', 'main_thermal_guard']]);
  assert.equal(mainAnalysis.diagnostics.sampleStatuses.resolved, 4);

  const guard1 = work.analyses['dev009-guard-b1'];
  const guard2 = work.analyses['dev009-guard-b2'];
  assert.equal(guard1.incidents[0].evidence[0].symbol, 'guard_thermal_guard');
  assert.equal(guard2.incidents[0].evidence[0].symbol, 'guard_thermal_protect');
  assert.equal(guard1.images[0].buildId, controllers.guardV1.buildId);
  assert.equal(guard2.images[0].buildId, controllers.guardV2.buildId);
  assert.notEqual(guard1.images[0].sha256, guard2.images[0].sha256);

  assert.equal(work.receipts.main.confirmed, true);
  assert.equal(work.receipts.guard1.confirmed, true);
  assert.equal(work.receipts.guard2.confirmed, true);
  assert.equal(work.receipts.partial.confirmed, false);
  assert.equal(work.receipts.partial.held, 1);

  const verified = await verifySideCredentialFile(work.paths.main, work.receipts.main.sha256);
  assert.deepEqual(verified, work.receipts.main);

  const cliVerify = await runCli('side-verify', work.paths.main);
  assert.equal(cliVerify.code, 0);
  assert.equal(cliVerify.json.confirmed, true);
  const wrongDigest = await runCli('side-verify', work.paths.main, 'd'.repeat(64));
  assert.equal(wrongDigest.code, 1);
  assert.match(wrongDigest.stderr, /摘要不匹配/);

  const reissue = await runCli('side-issue', work.root, 'dev009-main', work.paths.main,
    'main', DUAL_DEVICE_ID, DUAL_EPISODE_ID, 'crew-main', 'main 本侧凭证说明');
  assert.equal(reissue.code, 0, reissue.stderr);
  assert.equal(reissue.json.sha256, work.receipts.main.sha256);

  const badSide = await runCli('side-issue', work.root, 'dev009-main',
    join(work.credDir, 'bad-side.json'), 'bridge', DUAL_DEVICE_ID, DUAL_EPISODE_ID);
  assert.equal(badSide.code, 1);
  assert.match(badSide.stderr, /侧别必须为 main/);

  const sideAudit = await runCli('side-audit', work.paths.main, work.main);
  assert.equal(sideAudit.code, 0);
  assert.equal(sideAudit.json.accepted, 2);
  assert.equal(sideAudit.json.replayedEvents, 9);
});

test('关联引擎按代码、容差与保序对齐区分相邻同码事故，不被交错上报带错配对', () => {
  const main = view('main', [
    node({ sequence: 4, timeMs: '10000', tick: '10000', recoverySequence: 5, recoveryTick: '10014', recoveryTimeMs: '10014' }),
    node({ sequence: 8, timeMs: '20000', tick: '20000', recoverySequence: 9, recoveryTick: '20016', recoveryTimeMs: '20016' }),
  ]);
  const guard = view('guard', [
    node({ role: 'guard', credentialSha256: 'g'.repeat(64), caseId: 'guard-case-0', sequence: 4,
      timeMs: '10040', tick: '10040', recoverySequence: 5, recoveryTick: '19900', recoveryTimeMs: '19900' }),
    node({ role: 'guard', credentialSha256: 'g'.repeat(64), caseId: 'guard-case-0', sequence: 4,
      timeMs: '20040', tick: '20040', recoverySequence: 5, recoveryTick: '20080', recoveryTimeMs: '20080' }),
  ]);
  const result = correlate([main, guard], 100n);
  assert.equal(result.conclusion, 'joint-recovered');
  assert.deepEqual(result.events.map((e) => e.members.map((m) => [m.caseId, m.sequence])), [
    [['main-case', 4], ['guard-case-0', 4]],
    [['main-case', 8], ['guard-case-0', 4]],
  ]);
  assert.deepEqual(result.events.map((e) => e.tripDeltaMs), ['40', '40']);
  assert.deepEqual(result.events.map((e) => e.recoveryDeltaMs), ['9886', '64']);
  // The slow guard E1 recovery stays attached to E1, never to the E2 pair.
  assert.equal(result.events[0].members[1].recoveryTick, '19900');
  assert.equal(result.events[1].members[1].recoveryTick, '20080');
});

test('同一侧换进程或映像后，两份批次凭证各自成为关联锚点', () => {
  const oldSha = 'g1'.padEnd(64, '0');
  const newSha = 'g2'.padEnd(64, '0');
  const main = view('main', [
    node({ sequence: 4, timeMs: '10000' }),
    node({ sequence: 8, timeMs: '20000' }),
  ]);
  const oldGuard = view('guard', [
    node({ role: 'guard', ordinal: 1, credentialSha256: oldSha,
      caseId: 'dev009-guard-b1', sequence: 4, timeMs: '10040' }),
  ], 1);
  const newGuard = view('guard', [
    node({ role: 'guard', ordinal: 2, credentialSha256: newSha,
      caseId: 'dev009-guard-b2', sequence: 4, timeMs: '20040' }),
  ], 2);
  const result = correlate([main, oldGuard, newGuard], 100n);
  assert.equal(result.conclusion, 'joint-recovered');
  assert.deepEqual(result.summary, {
    credentials: 3, mainIncidents: 2, guardIncidents: 2,
    correlated: 2, confirmed: 2, conflict: 0, unmatched: 0,
  });
  assert.equal(result.events[0].members[1].credentialSha256, oldSha);
  assert.equal(result.events[1].members[1].credentialSha256, newSha);
});

test('容差窗外、代码不同或候选不唯一时关联不能成立', () => {
  const tooFar = correlate([
    view('main', [node({ timeMs: '10000' })]),
    view('guard', [node({ role: 'guard', timeMs: '10200' })]),
  ], 100n);
  assert.equal(tooFar.conclusion, 'joint-pending');
  assert.equal(tooFar.summary.correlated, 0);
  assert.equal(tooFar.summary.unmatched, 2);
  assert.ok(tooFar.blockers.includes('no-correlated-incident'));

  const codeClash = correlate([
    view('main', [node({ code: 'over-temperature', channel: 'thermal', timeMs: '10000' })]),
    view('guard', [node({ role: 'guard', code: 'over-current', channel: 'power', timeMs: '10010' })]),
  ], 100n);
  assert.equal(codeClash.summary.correlated, 0);

  const ambiguous = correlate([
    view('main', [node({ sequence: 4, timeMs: '10000' })]),
    view('guard', [
      node({ role: 'guard', sequence: 4, timeMs: '10040' }),
      node({ role: 'guard', sequence: 5, timeMs: '10080' }),
    ]),
  ], 100n);
  assert.equal(ambiguous.conclusion, 'joint-pending');
  assert.equal(ambiguous.events[0].status, 'conflict');
  assert.ok(ambiguous.events[0].reasons.includes('ambiguous-correlation'));
  assert.equal(ambiguous.summary.unmatched, 1);

  const witnessed = correlate([
    view('main', [node({ timeMs: '10000' })]),
    view('guard', [node({ role: 'guard', timeMs: '10040', readiness: 'hold',
      readinessReasons: ['insufficient-attribution'], decisionAction: 'hold' })]),
  ], 100n);
  assert.ok(witnessed.events[0].reasons.includes('guard-witness-incomplete'));
  assert.ok(witnessed.events[0].reasons.includes('guard-not-accepted'));
  assert.equal(witnessed.conclusion, 'joint-pending');

  assert.throws(() => correlate([view('main', [node()])], 100n), /主控制与独立保护侧/);
});

test('完整两侧三凭证联合签发、核验、防篡改与原始采集审计贯通', async () => {
  const work = await createScenario('joint-happy');
  const jointPath = join(work.jointDir, 'joint-recovered.json');
  const issued = await runCli('joint-issue', jointPath,
    work.paths.main, work.paths.guard1, work.paths.guard2,
    '--tolerance', '100', '--reviewer', 'duty-manager', '--note', '整机联合恢复');
  assert.equal(issued.code, 0, issued.stderr);
  assert.equal(issued.json.conclusion, 'joint-recovered');
  assert.deepEqual(issued.json.summary, {
    credentials: 3, mainIncidents: 2, guardIncidents: 2,
    correlated: 2, confirmed: 2, conflict: 0, unmatched: 0,
  });
  assert.deepEqual(issued.json.events.map((e) => e.members.map((m) =>
    [m.role, m.caseId, m.sequence, m.credentialSha256])), [
    [['main', 'dev009-main', 4, work.receipts.main.sha256],
      ['guard', 'dev009-guard-b1', 4, work.receipts.guard1.sha256]],
    [['main', 'dev009-main', 8, work.receipts.main.sha256],
      ['guard', 'dev009-guard-b2', 4, work.receipts.guard2.sha256]],
  ]);

  const verified = await runCli('joint-verify', jointPath, issued.json.sha256);
  assert.equal(verified.code, 0);
  assert.equal(verified.json.conclusion, 'joint-recovered');
  const mismatch = await runCli('joint-verify', jointPath, 'f'.repeat(64));
  assert.equal(mismatch.code, 1);
  assert.match(mismatch.stderr, /摘要不匹配/);

  const reissue = await runCli('joint-issue', jointPath,
    work.paths.main, work.paths.guard1, work.paths.guard2,
    '--tolerance', '100', '--reviewer', 'duty-manager', '--note', '整机联合恢复');
  assert.equal(reissue.code, 0, reissue.stderr);
  assert.equal(reissue.json.sha256, issued.json.sha256);

  // Outer seal tamper.
  const tamperedOuter = join(work.jointDir, 'tampered-outer.json');
  const outerPacket = JSON.parse(await readFile(jointPath, 'utf8'));
  outerPacket.reviewer = 'forged-officer';
  await writeFile(tamperedOuter, JSON.stringify(outerPacket));
  const outerResult = await runCli('joint-verify', tamperedOuter);
  assert.equal(outerResult.code, 1);
  assert.match(outerResult.stderr, /内容摘要不符/);

  // Re-sealed correlation tamper is caught by re-derivation from credentials.
  const tamperedCorrelation = join(work.jointDir, 'tampered-correlation.json');
  const packet = JSON.parse(await readFile(jointPath, 'utf8'));
  const { sha256: _seal, ...unsigned } = packet;
  unsigned.correlation.events[0].tripDeltaMs = '999';
  packet.sha256 = documentHash(unsigned);
  await writeFile(tamperedCorrelation, JSON.stringify(packet));
  await assert.rejects(verifyJointCredentialFile(tamperedCorrelation), /重算结果不符/);

  const audited = await auditJointCredential(jointPath,
    [work.main, work.guard1, work.guard2]);
  assert.equal(audited.conclusion, 'joint-recovered');
  assert.deepEqual(audited.auditedSides.map((s) => [s.role, s.caseId, s.replayedEvents]), [
    ['main', 'dev009-main', 9],
    ['guard', 'dev009-guard-b1', 5],
    ['guard', 'dev009-guard-b2', 5],
  ]);

  const cliAudit = await runCli('joint-audit', jointPath,
    work.main, work.guard1, work.guard2, '--expected', issued.json.sha256);
  assert.equal(cliAudit.code, 0, cliAudit.stderr);
  assert.equal(cliAudit.json.auditedBundles, 3);

  const linked = await runCli('joint-link', jointPath,
    work.paths.main, work.paths.guard1, work.paths.guard2);
  assert.equal(linked.code, 0, linked.stderr);
  assert.deepEqual(linked.json.linked.map((item) =>
    [item.side, item.caseId, item.jointEvents]), [
    ['main', 'dev009-main', ['JE-001', 'JE-002']],
    ['guard', 'dev009-guard-b1', ['JE-001']],
    ['guard', 'dev009-guard-b2', ['JE-002']],
  ]);
  const linkNegative = await runCli('joint-link', jointPath, work.paths.partial);
  assert.equal(linkNegative.code, 1);
  assert.match(linkNegative.stderr, /未被该联合材料接续/);

  await assert.rejects(auditJointCredential(jointPath, [work.main, work.guard1]),
    /对应的采集包缺失或重放不符/);
  await assert.rejects(auditJointCredential(jointPath, [work.main, work.guard1, work.partial]),
    /对应的采集包缺失或重放不符/);
  await assert.rejects(auditJointCredential(jointPath,
    [work.main, work.guard1, work.guard2, work.slotMismatch]),
    /不属于联合凭证引用的任何一侧案件/);
});

test('联合尚未成立时就绪侧凭证仍可独立核验，事后联合材料锚定同一保护事件', async () => {
  const work = await createScenario('joint-pending');
  const earlyPath = join(work.jointDir, 'early.json');
  const early = await runCli('joint-issue', earlyPath,
    work.paths.main, work.paths.partial, '--tolerance', '100');
  assert.equal(early.code, 0, early.stderr);
  assert.equal(early.json.conclusion, 'joint-pending');
  assert.equal(early.json.summary.confirmed, 0);
  assert.ok(early.json.blockers.some((b) => b.includes('JE-001:guard-witness-incomplete')));
  assert.ok(early.json.blockers.some((b) => b.includes('guard-not-accepted')));
  assert.ok(early.json.blockers.some((b) =>
    b === 'main:dev009-main#8:no-cross-side-counterpart'));
  const pair = early.json.events[0];
  assert.equal(pair.status, 'conflict');
  assert.deepEqual(pair.members.map((m) => [m.role, m.caseId, m.sequence]), [
    ['main', 'dev009-main', 4],
    ['guard', 'dev009-guard-partial', 4],
  ]);

  const preview = await previewJointCorrelation([work.paths.main, work.paths.partial], 100);
  assert.equal(preview.correlation.conclusion, 'joint-pending');
  assert.equal(preview.sides[0].confirmed, true);

  // The ready main side's credential was issued before the joint existed and
  // still verifies on its own.
  const mainStandalone = await runCli('side-verify', work.paths.main);
  assert.equal(mainStandalone.code, 0);
  assert.equal(mainStandalone.json.confirmed, true);
  assert.equal(mainStandalone.json.sha256, work.receipts.main.sha256);

  // Later complete guard batches produce the recovered joint material whose
  // anchors name the exact earlier main credential and protection sequences.
  const finalPath = join(work.jointDir, 'final.json');
  const final = await issueJointCredential({
    destination: finalPath,
    credentialPaths: [work.paths.main, work.paths.guard1, work.paths.guard2],
    toleranceMs: 100,
  });
  assert.equal(final.conclusion, 'joint-recovered');
  assert.equal(final.events[0].members[0].credentialSha256, work.receipts.main.sha256);
  assert.equal(final.events[0].members[0].sequence, 4);
  assert.equal(final.events[1].members[0].sequence, 8);
});

test('设备或维护批次不一致、缺侧与非法入口被拒绝', async () => {
  const work = await createScenario('joint-guards');
  const otherDevicePath = join(work.credDir, 'main-other-device.json');
  await issueSideCredential({
    root: work.root, caseId: 'dev009-main', destination: otherDevicePath,
    side: 'main', deviceId: 'other-device', episodeId: DUAL_EPISODE_ID,
  });
  const mismatch = await runCli('joint-issue', join(work.jointDir, 'mismatch.json'),
    otherDevicePath, work.paths.guard1);
  assert.equal(mismatch.code, 1);
  assert.match(mismatch.stderr, /同一设备或同一维护批次/);

  const onlyOne = await runCli('joint-issue', join(work.jointDir, 'one.json'), work.paths.main);
  assert.equal(onlyOne.code, 2);
  assert.match(onlyOne.stderr, /至少两份/);

  const unknown = await runCli('frobnicate');
  assert.equal(unknown.code, 2);
  assert.match(unknown.stderr, /用法/);

  const missingArg = await runCli('side-verify');
  assert.equal(missingArg.code, 2);
  assert.match(missingArg.stderr, /用法/);

  const help = await runCli('--help');
  assert.equal(help.code, 0);
  assert.match(help.stdout, /side-issue/);
  assert.match(help.stdout, /joint-link/);
  assert.match(help.stdout, /joint-audit/);
});

test('一侧漏采或映像身份缺失只影响本侧结论，不得充当另一侧依据', async () => {
  const work = await createScenario('isolation');
  const slotAnalysis = work.analyses['dev009-guard-slot'];
  assert.equal(slotAnalysis.diagnostics.sampleStatuses['image-missing'], 2);
  assert.deepEqual(slotAnalysis.incidents[0].reasons, ['insufficient-attribution']);
  assert.equal(work.analyses['dev009-main'].diagnostics.sampleStatuses.resolved, 4);

  // The slot-mismatch side can still audit its own bundle.
  const ownAudit = await auditSideCredential(work.paths.slot, work.slotMismatch);
  assert.equal(ownAudit.held, 1);
  assert.equal(ownAudit.replayedEvents, 5);

  // But its bundle cannot replay the main side credential.
  await assert.rejects(auditSideCredential(work.paths.main, work.guard1),
    /案件或站点不同/);

  const pendingPath = join(work.jointDir, 'slot-pending.json');
  const pending = await issueJointCredential({
    destination: pendingPath,
    credentialPaths: [work.paths.main, work.paths.slot],
    toleranceMs: 100,
  });
  assert.equal(pending.conclusion, 'joint-pending');
  assert.ok(pending.blockers.some((b) => b.includes('guard-witness-incomplete')));
  // Trip correlation itself still uses only code/time/order data and records
  // the paired anchor; the missing image never crosses into main's witnesses.
  assert.equal(pending.events[0].members[0].readiness, 'eligible');
  assert.equal(pending.events[0].members[1].readiness, 'hold');
});
