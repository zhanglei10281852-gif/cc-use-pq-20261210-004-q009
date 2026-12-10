import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DUAL_DEVICE_ID,
  DUAL_EPISODE_ID,
  buildDualControllers,
  runSide,
  writeDualBundles,
} from './dual.js';

function cli(expectedStatus, ...args) {
  const result = spawnSync(process.execPath, ['src/cli.js', ...args], {
    encoding: 'utf8',
    timeout: 20000,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== expectedStatus) {
    throw new Error(`CLI ${args[0]} 期望退出 ${expectedStatus}，实际 ${result.status}\n${result.stderr}`);
  }
  return expectedStatus === 0 ? JSON.parse(result.stdout) : result.stderr;
}

const work = await mkdtemp(join(tmpdir(), 'charge-joint-rehearse-'));
const report = { phases: {} };
try {
  const controllers = await buildDualControllers(join(work, 'native'));
  const runs = [
    runSide(controllers.main),
    runSide(controllers.guardV1),
    runSide(controllers.guardV2),
  ];
  const scenario = await writeDualBundles(work, controllers, runs);
  const bundles = scenario.directories;
  const root = join(work, 'cases');
  const credDir = join(work, 'credentials');
  const jointDir = join(work, 'joint');

  // ---- 1. Ingest the four independent side collections -------------------
  const mainState = cli(0, 'ingest', root, bundles.main);
  const guard1State = cli(0, 'ingest', root, bundles.guard1);
  const guard2State = cli(0, 'ingest', root, bundles.guard2);
  const partialState = cli(0, 'ingest', root, bundles.partial);
  assert.equal(mainState.incidents.length, 2);
  assert.deepEqual(mainState.incidents.map((i) => i.sequence), [4, 8]);
  assert.deepEqual(mainState.incidents.map((i) => i.readiness), ['eligible', 'eligible']);
  assert.deepEqual(mainState.incidents[0].evidence.map((p) => p.symbol),
    ['main_thermal_guard', 'main_thermal_guard']);
  assert.equal(mainState.incidents[0].recovery.durationTicks, '14');
  assert.equal(mainState.incidents[1].recovery.durationTicks, '16');
  assert.equal(guard1State.incidents[0].evidence[0].symbol, 'guard_thermal_guard');
  assert.equal(guard1State.incidents[0].recovery.tick, '19900');
  assert.equal(guard1State.incidents[0].recovery.durationTicks, '9860');
  assert.equal(guard2State.incidents[0].evidence[0].symbol, 'guard_thermal_protect');
  assert.notEqual(controllers.guardV1.buildId, controllers.guardV2.buildId);
  assert.deepEqual(partialState.incidents[0].reasons,
    ['insufficient-attribution', 'lookback-gap']);
  report.phases.ingest = {
    mainIncidents: mainState.incidents.length,
    guardBatches: ['dev009-guard-b1', 'dev009-guard-b2'],
    guardImageBuildIds: { v1: controllers.guardV1.buildId, v2: controllers.guardV2.buildId },
    partialReasons: partialState.incidents[0].reasons,
  };

  // ---- 2. Each side's monitoring crew completes its own review -----------
  cli(0, 'decide', root, 'dev009-main', '0', 'main-e1-accept', '4', 'monitor-main',
    'accept', 'E1 主控制热保护有两个定位函数采样与匹配恢复');
  cli(0, 'decide', root, 'dev009-main', '1', 'main-e2-accept', '8', 'monitor-main',
    'accept', 'E2 相邻热保护独立成案，证据同样完整');
  cli(0, 'decide', root, 'dev009-guard-b1', '0', 'guard-b1-e1-accept', '4', 'monitor-guard',
    'accept', '旧进程旧映像批次的 E1 见证完整，迟到恢复仍引用本次跳闸');
  cli(0, 'decide', root, 'dev009-guard-b2', '0', 'guard-b2-e2-accept', '4', 'monitor-guard',
    'accept', '换映像新进程批次的 E2 见证完整');
  cli(0, 'decide', root, 'dev009-guard-partial', '0', 'guard-partial-e1-hold', '4', 'monitor-guard',
    'hold', '第二采样缺失且前窗存在缺口，本侧暂缓');

  // ---- 3. Ready sides issue and independently verify their credentials --
  const mainCredPath = join(credDir, 'main.json');
  const guard1CredPath = join(credDir, 'guard-b1.json');
  const guard2CredPath = join(credDir, 'guard-b2.json');
  const partialCredPath = join(credDir, 'guard-partial.json');
  const mainCred = cli(0, 'side-issue', root, 'dev009-main', mainCredPath, 'main',
    DUAL_DEVICE_ID, DUAL_EPISODE_ID, 'monitor-main', '主控制两侧相邻热保护均有本地函数见证');
  const guard1Cred = cli(0, 'side-issue', root, 'dev009-guard-b1', guard1CredPath, 'guard',
    DUAL_DEVICE_ID, DUAL_EPISODE_ID, 'monitor-guard', '保护侧旧映像批次 E1 凭证');
  const guard2Cred = cli(0, 'side-issue', root, 'dev009-guard-b2', guard2CredPath, 'guard',
    DUAL_DEVICE_ID, DUAL_EPISODE_ID, 'monitor-guard', '保护侧换映像后批次 E2 凭证');
  const partialCred = cli(0, 'side-issue', root, 'dev009-guard-partial', partialCredPath, 'guard',
    DUAL_DEVICE_ID, DUAL_EPISODE_ID, 'monitor-guard', '保护侧缺口批次暂缓凭证');
  assert.equal(mainCred.confirmed, true);
  assert.equal(guard1Cred.confirmed, true);
  assert.equal(guard2Cred.confirmed, true);
  assert.equal(partialCred.confirmed, false);
  assert.equal(partialCred.held, 1);
  // Recipient's native step: offline independent verification with digest.
  const mainVerified = cli(0, 'side-verify', mainCredPath, mainCred.sha256);
  assert.equal(mainVerified.sha256, mainCred.sha256);
  assert.equal(mainVerified.confirmed, true);
  const guard1Verified = cli(0, 'side-verify', guard1CredPath);
  assert.equal(guard1Verified.caseId, 'dev009-guard-b1');
  assert.equal(guard1Verified.evidenceComplete, true);
  assert.equal(guard1Verified.confirmed, true);
  assert.match(cli(1, 'side-verify', mainCredPath, 'd'.repeat(64)), /摘要不匹配/);
  report.phases.sideCredentials = {
    main: { sha256: mainCred.sha256, confirmed: mainCred.confirmed },
    guardB1: { sha256: guard1Cred.sha256, buildId: controllers.guardV1.buildId, confirmed: guard1Cred.confirmed },
    guardB2: { sha256: guard2Cred.sha256, buildId: controllers.guardV2.buildId, confirmed: guard2Cred.confirmed },
    partial: { sha256: partialCred.sha256, confirmed: partialCred.confirmed },
  };

  // ---- 4. While the guard side is incomplete, joint material is pending --
  const earlyJointPath = join(jointDir, 'early-pending.json');
  const earlyJoint = cli(0, 'joint-issue', earlyJointPath, mainCredPath, partialCredPath,
    '--tolerance', '100', '--reviewer', 'duty-manager', '--note', '保护侧缺口批次尚未补齐');
  assert.equal(earlyJoint.conclusion, 'joint-pending');
  assert.equal(earlyJoint.summary.confirmed, 0);
  assert.ok(earlyJoint.blockers.some((b) => b.includes('guard-witness-incomplete')));
  assert.ok(earlyJoint.blockers.some((b) => b.includes('dev009-main#8:no-cross-side-counterpart')));
  const earlyPreview = cli(0, 'joint-correlate', mainCredPath, partialCredPath, '--tolerance', '100');
  assert.equal(earlyPreview.correlation.conclusion, 'joint-pending');
  // The ready main credential remains usable on its own throughout.
  assert.equal(cli(0, 'side-verify', mainCredPath).confirmed, true);
  report.phases.earlyJoint = {
    conclusion: earlyJoint.conclusion,
    blockers: earlyJoint.blockers,
  };

  // ---- 5. Final joint review over main + both guard image batches --------
  const finalJointPath = join(jointDir, 'joint-recovered.json');
  const finalJoint = cli(0, 'joint-issue', finalJointPath,
    mainCredPath, guard1CredPath, guard2CredPath,
    '--tolerance', '100', '--reviewer', 'duty-manager',
    '--note', '跨侧关联区分两件相邻热保护，两侧见证齐备，换机映像不影响旧批次凭证');
  assert.equal(finalJoint.conclusion, 'joint-recovered', JSON.stringify(finalJoint.blockers));
  assert.deepEqual(finalJoint.summary, {
    credentials: 3, mainIncidents: 2, guardIncidents: 2,
    correlated: 2, confirmed: 2, conflict: 0, unmatched: 0,
  });
  const [eventE1, eventE2] = finalJoint.events;
  assert.equal(eventE1.jointEventId, 'JE-001');
  assert.equal(eventE1.code, 'over-temperature');
  assert.equal(eventE1.tripDeltaMs, '40');
  assert.equal(eventE1.recoveryDeltaMs, '9886');
  assert.equal(eventE1.status, 'confirmed');
  assert.deepEqual(eventE1.members.map((m) => [m.role, m.caseId, m.sequence, m.credentialSha256]), [
    ['main', 'dev009-main', 4, mainCred.sha256],
    ['guard', 'dev009-guard-b1', 4, guard1Cred.sha256],
  ]);
  assert.equal(eventE1.members[1].recoverySequence, 5);
  assert.equal(eventE1.members[1].recoveryTick, '19900');
  assert.equal(eventE2.jointEventId, 'JE-002');
  assert.equal(eventE2.tripDeltaMs, '40');
  assert.equal(eventE2.recoveryDeltaMs, '64');
  assert.deepEqual(eventE2.members.map((m) => [m.role, m.caseId, m.sequence, m.credentialSha256]), [
    ['main', 'dev009-main', 8, mainCred.sha256],
    ['guard', 'dev009-guard-b2', 4, guard2Cred.sha256],
  ]);

  // Recipient verifies the joint credential with the out-of-band digest.
  const jointVerified = cli(0, 'joint-verify', finalJointPath, finalJoint.sha256);
  assert.equal(jointVerified.conclusion, 'joint-recovered');
  assert.match(cli(1, 'joint-verify', finalJointPath, 'e'.repeat(64)), /摘要不匹配/);

  // Replay every side's original capture independently against the joint pack.
  const audited = cli(0, 'joint-audit', finalJointPath,
    bundles.main, bundles.guard1, bundles.guard2, '--expected', finalJoint.sha256);
  assert.equal(audited.conclusion, 'joint-recovered');
  assert.deepEqual(audited.auditedSides.map((s) => [s.role, s.caseId, s.replayedEvents]), [
    ['main', 'dev009-main', 9],
    ['guard', 'dev009-guard-b1', 5],
    ['guard', 'dev009-guard-b2', 5],
  ]);
  assert.match(cli(1, 'joint-audit', finalJointPath, bundles.main, bundles.guard1),
    /对应的采集包缺失或重放不符/);

  // Recipient cross-checks the separately held side credentials are exactly
  // the ones the joint material continues for the same protection events.
  const linked = cli(0, 'joint-link', finalJointPath,
    mainCredPath, guard1CredPath, guard2CredPath);
  assert.equal(linked.conclusion, 'joint-recovered');
  assert.deepEqual(linked.linked.map((item) => [item.side, item.caseId, item.jointEvents]), [
    ['main', 'dev009-main', ['JE-001', 'JE-002']],
    ['guard', 'dev009-guard-b1', ['JE-001']],
    ['guard', 'dev009-guard-b2', ['JE-002']],
  ]);
  assert.match(cli(1, 'joint-link', finalJointPath, partialCredPath), /未被该联合材料接续/);

  // ---- 6. Isolation: one side's unresolved image is not the other's basis
  const slotRoot = join(work, 'cases-slot');
  cli(0, 'ingest', slotRoot, bundles.slotMismatch);
  const slotState = cli(0, 'inspect', slotRoot, 'dev009-guard-slot');
  assert.equal(slotState.incidents[0].readiness, 'hold');
  assert.deepEqual(slotState.incidents[0].reasons, ['insufficient-attribution']);
  cli(0, 'decide', slotRoot, 'dev009-guard-slot', '0', 'slot-e1-hold', '4', 'monitor-guard',
    'hold', '映射槽缺少对应映像身份，不能臆测函数');
  const slotCredPath = join(credDir, 'guard-slot.json');
  const slotCred = cli(0, 'side-issue', slotRoot, 'dev009-guard-slot', slotCredPath, 'guard',
    DUAL_DEVICE_ID, DUAL_EPISODE_ID);
  const isolated = cli(0, 'joint-issue', join(jointDir, 'slot-pending.json'),
    mainCredPath, slotCredPath);
  assert.equal(isolated.conclusion, 'joint-pending');
  assert.ok(isolated.blockers.some((b) => b.includes('guard-witness-incomplete')));
  // Main's own credential and its real symbol witnesses are untouched.
  const mainRecheck = cli(0, 'side-audit', mainCredPath, bundles.main);
  assert.equal(mainRecheck.accepted, 2);
  assert.equal(mainRecheck.replayedEvents, 9);
  report.phases.finalJoint = {
    sha256: finalJoint.sha256,
    conclusion: finalJoint.conclusion,
    events: finalJoint.events.map((e) => ({
      id: e.jointEventId, code: e.code, deltaMs: e.tripDeltaMs,
      pair: e.members.map((m) => `${m.role}:${m.caseId}#${m.sequence}`),
    })),
    audit: audited.auditedSides,
    isolationSlotPending: isolated.blockers,
  };

  console.log(JSON.stringify(report, null, 2));
} finally {
  await rm(work, { recursive: true, force: true });
}
