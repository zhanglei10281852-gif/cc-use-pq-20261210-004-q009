import { basename, dirname, resolve } from 'node:path';
import { analyzeBundle } from '../case/analysis.js';
import { boundedFile, fields, identifier, jsonBytes } from '../case/input.js';
import { documentHash } from '../case/review.js';
import { writeSealedDocument } from '../case/write.js';
import {
  readSideCredentialFile,
  verifySideCredential,
} from '../side/credential.js';
import {
  DEFAULT_TOLERANCE_MS,
  buildSideViews,
  correlate,
} from './correlate.js';

export const JOINT_CREDENTIAL_BYTES = 128 * 1024 * 1024;
const NOTE_LIMIT = 400;
export const DEFAULT_JOINT_REVIEWER = 'duty-manager';
export const DEFAULT_JOINT_NOTE = '依据可核对的跨侧事故关联与两侧各自运行见证作出整机联合复核';

const AUDIT_DIMENSIONS = [
  ['manifestHash', '采集声明'],
  ['session', '设备运行会话'],
  ['coverage', '采集覆盖'],
  ['images', '映像清单'],
  ['incidents', '停机证据'],
  ['diagnostics', '取证诊断'],
  ['policy', '保护策略'],
];

function validateJointNote(note) {
  if (typeof note !== 'string' || note.trim() !== note || note.length < 1
      || note.length > NOTE_LIMIT || /[\p{Cc}\p{Cs}]/u.test(note)) {
    throw new Error('联合复核说明须为 1 至 400 字符的单行文本');
  }
}

function validateTolerance(value) {
  const text = String(value);
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(Number(text)) || Number(text) > 10_000_000) {
    throw new Error('跨侧关联容差须为 1 至 10000000 的毫秒整数');
  }
  return BigInt(text);
}

export function assertSameDeviceEpisode(credentials) {
  if (credentials.length < 2) {
    throw new Error('联合复核至少需要主控制与独立保护侧两份本侧凭证');
  }
  const deviceId = credentials[0].deviceId;
  const episodeId = credentials[0].episodeId;
  identifier(deviceId, '设备标识');
  identifier(episodeId, '维护批次标识');
  let hasMain = false;
  let hasGuard = false;
  for (const credential of credentials) {
    if (credential.deviceId !== deviceId || credential.episodeId !== episodeId) {
      throw new Error('本侧凭证不属于同一设备或同一维护批次，不能联合复核');
    }
    if (credential.side === 'main') hasMain = true;
    if (credential.side === 'guard') hasGuard = true;
  }
  if (!hasMain || !hasGuard) {
    throw new Error('联合复核必须同时包含 main（主控制）与 guard（独立保护侧）凭证');
  }
  return { deviceId, episodeId };
}

// Build the unsigned joint material from already-verified side credential
// objects. The correlation is re-derived by the verifier later, so the joint
// seal never trusts a correlation claim that the embedded credentials do not
// reproduce.
export function buildJointDocument(credentials, options = {}) {
  const { deviceId, episodeId } = assertSameDeviceEpisode(credentials);
  const tolerance = validateTolerance(options.toleranceMs ?? DEFAULT_TOLERANCE_MS.toString());
  const reviewer = options.reviewer ?? DEFAULT_JOINT_REVIEWER;
  identifier(reviewer, '联合复核人标识');
  const note = options.note ?? DEFAULT_JOINT_NOTE;
  validateJointNote(note);
  const views = buildSideViews(credentials);
  const correlation = correlate(views, tolerance);
  const unsigned = {
    kind: 'joint-credential',
    schema: 1,
    deviceId,
    episodeId,
    rule: correlation.rule,
    toleranceMs: correlation.toleranceMs,
    reviewer,
    note,
    credentials,
    correlation,
  };
  return { ...unsigned, sha256: documentHash(unsigned) };
}

export function jointReceipt(packet, sideReceipts = []) {
  return {
    kind: 'joint-credential',
    sha256: packet.sha256,
    deviceId: packet.deviceId,
    episodeId: packet.episodeId,
    conclusion: packet.correlation.conclusion,
    rule: packet.rule,
    toleranceMs: packet.toleranceMs,
    reviewer: packet.reviewer,
    note: packet.note,
    summary: packet.correlation.summary,
    blockers: packet.correlation.blockers,
    sides: packet.credentials.map((credential, index) => ({
      role: credential.side,
      sideLabel: credential.sideLabel,
      caseId: credential.caseId,
      credentialSha256: credential.sha256,
      confirmed: sideReceipts[index]?.confirmed ?? null,
      accepted: sideReceipts[index]?.accepted ?? null,
      held: sideReceipts[index]?.held ?? null,
    })),
    events: packet.correlation.events.map((event) => ({
      jointEventId: event.jointEventId,
      code: event.code,
      channel: event.channel,
      status: event.status,
      tripDeltaMs: event.tripDeltaMs,
      recoveryDeltaMs: event.recoveryDeltaMs,
      reasons: event.reasons,
      members: event.members.map((member) => ({
        role: member.role,
        credentialSha256: member.credentialSha256,
        caseId: member.caseId,
        sequence: member.sequence,
        tick: member.tick,
        timeMs: member.timeMs,
        outcome: member.outcome,
        recoverySequence: member.recoverySequence,
        recoveryTick: member.recoveryTick,
        recoveryTimeMs: member.recoveryTimeMs,
        readiness: member.readiness,
        readinessReasons: member.readinessReasons,
        decisionAction: member.decisionAction,
        decisionOperator: member.decisionOperator,
      })),
    })),
    unmatched: packet.correlation.unmatched,
  };
}

export function verifyJointCredential(packet, expectedHash) {
  fields(packet, ['kind', 'schema', 'deviceId', 'episodeId', 'rule', 'toleranceMs',
    'reviewer', 'note', 'credentials', 'correlation', 'sha256'], '联合凭证');
  if (packet.kind !== 'joint-credential' || packet.schema !== 1) {
    throw new Error('联合凭证协议版本无效');
  }
  if (typeof packet.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(packet.sha256)) {
    throw new Error('联合凭证摘要格式无效');
  }
  const { sha256, ...unsigned } = packet;
  if (documentHash(unsigned) !== sha256) {
    throw new Error('联合凭证内容摘要不符');
  }
  if (expectedHash !== undefined && expectedHash !== sha256) {
    throw new Error('联合凭证与接收方持有的摘要不匹配');
  }
  if (!Array.isArray(packet.credentials)) {
    throw new Error('联合凭证缺少两侧本侧凭证');
  }
  const sideReceipts = packet.credentials.map((credential) => verifySideCredential(credential));
  assertSameDeviceEpisode(packet.credentials);
  const tolerance = validateTolerance(packet.toleranceMs);
  const redrived = correlate(buildSideViews(packet.credentials), tolerance);
  if (documentHash(redrived) !== documentHash(packet.correlation)) {
    throw new Error('联合关联与两侧凭证重算结果不符');
  }
  return jointReceipt(packet, sideReceipts);
}

export async function readJointPacket(path) {
  const absolute = resolve(path);
  const bytes = await boundedFile(dirname(absolute), basename(absolute), JOINT_CREDENTIAL_BYTES);
  return jsonBytes(bytes, '联合凭证');
}

export async function verifyJointCredentialFile(path, expectedHash) {
  return verifyJointCredential(await readJointPacket(path), expectedHash);
}

async function loadCredentialPaths(paths) {
  if (!Array.isArray(paths) || paths.length < 2) {
    throw new Error('联合复核至少需要两份本侧凭证路径');
  }
  const loaded = await Promise.all(paths.map((path) => readSideCredentialFile(path)));
  return loaded;
}

// Seal a joint credential from side credential files. Identical inputs and an
// existing identical destination return the existing receipt; different
// content at the destination is rejected.
export async function issueJointCredential(options) {
  const { destination, credentialPaths, toleranceMs, reviewer, note } = options;
  const loaded = await loadCredentialPaths(credentialPaths);
  const document = buildJointDocument(loaded.map((item) => item.credential), {
    toleranceMs,
    reviewer,
    note,
  });
  const path = resolve(destination);
  try {
    await writeSealedDocument(path, document, JOINT_CREDENTIAL_BYTES);
  } catch (error) {
    if (error?.code !== 'EEXIST') {
      throw error;
    }
    const existing = await readJointPacket(path);
    const receipt = verifyJointCredential(existing);
    if (existing.sha256 !== document.sha256) {
      throw new Error('联合凭证路径已存在不同内容，不得覆盖');
    }
    return receipt;
  }
  return verifyJointCredential(document);
}

// Read-only correlation preview for the monitoring crew before the joint
// package is sealed.
export async function previewJointCorrelation(credentialPaths, toleranceMs) {
  const loaded = await loadCredentialPaths(credentialPaths);
  const credentials = loaded.map((item) => item.credential);
  const { deviceId, episodeId } = assertSameDeviceEpisode(credentials);
  const tolerance = validateTolerance(toleranceMs ?? DEFAULT_TOLERANCE_MS.toString());
  const correlation = correlate(buildSideViews(credentials), tolerance);
  return {
    kind: 'joint-correlation-preview',
    deviceId,
    episodeId,
    rule: correlation.rule,
    toleranceMs: correlation.toleranceMs,
    sides: loaded.map((item) => ({
      role: item.receipt.side,
      sideLabel: item.receipt.sideLabel,
      caseId: item.receipt.caseId,
      credentialSha256: item.receipt.sha256,
      confirmed: item.receipt.confirmed,
      evidenceComplete: item.receipt.evidenceComplete,
      accepted: item.receipt.accepted,
      held: item.receipt.held,
    })),
    correlation,
  };
}

// Cross-check side credential files held by a recipient against a sealed
// joint package: every supplied credential must be one of the credentials
// anchored (by outer SHA-256) inside the joint material, and the joint events
// referencing it must name protection incidents present in that credential.
export async function linkJointCredentials(packetPath, credentialPaths, expectedHash) {
  const packet = await readJointPacket(packetPath);
  const receipt = verifyJointCredential(packet, expectedHash);
  if (!Array.isArray(credentialPaths) || credentialPaths.length === 0) {
    throw new Error('joint-link 需要至少一个本侧凭证路径');
  }
  const anchored = new Map(packet.credentials.map((credential) => [credential.sha256, credential]));
  const linked = [];
  for (const credentialPath of credentialPaths) {
    const { credential, receipt: sideReceipt } = await readSideCredentialFile(credentialPath);
    const embedded = anchored.get(credential.sha256);
    if (!embedded) {
      throw new Error(`本侧凭证 ${credential.sha256.slice(0, 12)} 未被该联合材料接续（摘要不在联合锚点中）`);
    }
    if (embedded.side !== credential.side || embedded.caseId !== credential.caseId) {
      throw new Error('联合锚点与本侧凭证的侧别或案件标识不符');
    }
    const sequences = new Set(sideReceipt.incidents.map((incident) => incident.sequence));
    const eventIds = [];
    for (const event of packet.correlation.events) {
      for (const member of event.members) {
        if (member.credentialSha256 === credential.sha256) {
          if (!sequences.has(member.sequence)) {
            throw new Error(`联合事件 ${event.jointEventId} 引用了凭证中不存在的停机序号 ${member.sequence}`);
          }
          eventIds.push(event.jointEventId);
        }
      }
    }
    linked.push({
      side: credential.side,
      sideLabel: credential.sideLabel,
      caseId: credential.caseId,
      credentialSha256: credential.sha256,
      confirmed: sideReceipt.confirmed,
      jointEvents: [...new Set(eventIds)],
    });
  }
  return {
    kind: 'joint-link',
    jointSha256: packet.sha256,
    conclusion: receipt.conclusion,
    linked,
  };
}

// Re-verify the joint package and replay every referenced side capture bundle
// independently. Bundle paths are matched to embedded side analyses by full
// analysis hash, so a missing or swapped side collection cannot be substituted
// for another side's basis.
export async function auditJointCredential(packetPath, bundlePaths, expectedHash) {
  const packet = await readJointPacket(packetPath);
  const receipt = verifyJointCredential(packet, expectedHash);
  if (!Array.isArray(bundlePaths) || bundlePaths.length === 0) {
    throw new Error('联合审计需要提供两侧原始采集包目录');
  }
  const replays = [];
  for (const bundlePath of bundlePaths) {
    replays.push({ bundlePath, analysis: await analyzeBundle(bundlePath) });
  }
  const assigned = new Set();
  const auditedSides = packet.credentials.map((credential) => {
    const recorded = credential.handover.body.analysis;
    const key = documentHash(recorded);
    const index = replays.findIndex((item, candidateIndex) =>
      !assigned.has(candidateIndex) && documentHash(item.analysis) === key);
    if (index < 0) {
      throw new Error(`凭证 ${credential.sha256.slice(0, 12)} 对应的采集包缺失或重放不符`);
    }
    assigned.add(index);
    const replay = replays[index].analysis;
    if (replay.caseId !== credential.caseId || replay.station !== credential.station) {
      throw new Error('联合审计中采集包与本侧凭证的案件或站点不同');
    }
    for (const [dimension, label] of AUDIT_DIMENSIONS) {
      if (documentHash(recorded[dimension]) !== documentHash(replay[dimension])) {
        throw new Error(`联合凭证中${label}与采集重放不符（${credential.side}/${credential.caseId}）`);
      }
    }
    if (documentHash(recorded) !== documentHash(replay)) {
      throw new Error('联合凭证案件分析与采集重放的格式或内容不符');
    }
    return {
      role: credential.side,
      sideLabel: credential.sideLabel,
      caseId: credential.caseId,
      credentialSha256: credential.sha256,
      bundlePath: replays[index].bundlePath,
      manifestSha256: replay.manifestHash,
      captureSha256: replay.coverage.sha256,
      replayedEvents: replay.coverage.events,
    };
  });
  for (const [index, item] of replays.entries()) {
    if (!assigned.has(index)) {
      throw new Error(`采集包 ${item.bundlePath} 不属于联合凭证引用的任何一侧案件`);
    }
  }
  return { ...receipt, auditedBundles: bundlePaths.length, auditedSides };
}
