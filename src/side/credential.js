import { basename, dirname, resolve } from 'node:path';
import { boundedFile, fields, identifier, jsonBytes } from '../case/input.js';
import { CaseReview, documentHash, verifyHandover } from '../case/review.js';

// A side credential wraps the ordinary fully-reviewed handover envelope and
// binds it to one side role of one device/maintenance episode. It is sealed
// with the same SHA-256 chain convention as handover packets; recipients only
// need the file and (optionally) an out-of-band expected digest.
export const SIDE_CREDENTIAL_BYTES = 64 * 1024 * 1024;

export const SIDE_ROLES = Object.freeze({
  main: '主控制',
  guard: '独立保护侧',
});

const HASH = /^[a-f0-9]{64}$/;
const NOTE_LIMIT = 400;
export const DEFAULT_SIDE_NOTE = '本侧运行采集已本地重放，停机证据与暂缓原因经逐事件人工复核，本侧结论独立成立';

export function validateAttestation(attestation) {
  fields(attestation, ['side', 'deviceId', 'episodeId', 'issuer', 'note'], '本侧凭证签注');
  const { side, deviceId, episodeId, issuer, note } = attestation;
  if (!Object.hasOwn(SIDE_ROLES, side)) {
    throw new Error('侧别必须为 main（主控制）或 guard（独立保护侧）');
  }
  identifier(deviceId, '设备标识');
  identifier(episodeId, '维护批次标识');
  identifier(issuer, '签发人标识');
  if (typeof note !== 'string' || note.trim() !== note || note.length < 1
      || note.length > NOTE_LIMIT || /[\p{Cc}\p{Cs}]/u.test(note)) {
    throw new Error('凭证说明须为 1 至 400 字符的单行文本');
  }
  return attestation;
}

export function buildSideCredential({ side, deviceId, episodeId, issuer, note, handover }) {
  validateAttestation({ side, deviceId, episodeId, issuer, note });
  fields(handover, ['body', 'sha256'], '案件移交封包');
  if (!handover.body || typeof handover.sha256 !== 'string') {
    throw new Error('本侧凭证缺少已封签的案件复核包');
  }
  const analysis = handover.body.analysis;
  if (!analysis || typeof analysis.caseId !== 'string' || typeof analysis.station !== 'string') {
    throw new Error('本侧凭证内封包缺少案件分析');
  }
  const unsigned = {
    kind: 'side-credential',
    schema: 1,
    side,
    sideLabel: SIDE_ROLES[side],
    deviceId,
    episodeId,
    caseId: analysis.caseId,
    station: analysis.station,
    issuer,
    note,
    handover,
  };
  return { ...unsigned, sha256: documentHash(unsigned) };
}

// Replay the inner review chain and project per-incident conclusions.
export function sideIncidents(handover) {
  const review = new CaseReview(handover.body.analysis);
  for (const entry of handover.body.reviews) {
    review.replay(entry);
  }
  if (review.head !== handover.body.head) {
    throw new Error('本侧凭证内封包复核日志末端不符');
  }
  return review.summary().incidents;
}

export function sideCredentialReceipt(credential, inner) {
  const incidents = sideIncidents(credential.handover).map((incident) => ({
    sequence: incident.sequence,
    code: incident.code,
    channel: incident.channel,
    tick: incident.tick,
    outcome: incident.outcome,
    readiness: incident.readiness,
    reasons: [...incident.reasons],
    recoverySequence: incident.recovery?.sequence ?? null,
    decision: incident.decision
      ? { requestId: incident.decision.id, action: incident.decision.action, operator: incident.decision.operator }
      : null,
  }));
  const evidenceComplete = incidents.every((incident) => incident.readiness === 'eligible');
  const confirmed = evidenceComplete && incidents.every((incident) => incident.decision?.action === 'accept');
  return {
    kind: 'side-credential',
    side: credential.side,
    sideLabel: credential.sideLabel,
    deviceId: credential.deviceId,
    episodeId: credential.episodeId,
    caseId: credential.caseId,
    station: credential.station,
    sha256: credential.sha256,
    handoverSha256: credential.handover.sha256,
    revision: inner.revision,
    accepted: inner.accepted,
    held: inner.held,
    evidenceComplete,
    confirmed,
    incidents,
    issuer: credential.issuer,
    note: credential.note,
  };
}

export function verifySideCredential(credential, expectedHash) {
  fields(credential, ['kind', 'schema', 'side', 'sideLabel', 'deviceId', 'episodeId', 'caseId',
    'station', 'issuer', 'note', 'handover', 'sha256'], '本侧凭证');
  if (credential.kind !== 'side-credential' || credential.schema !== 1) {
    throw new Error('本侧凭证协议版本无效');
  }
  if (!Object.hasOwn(SIDE_ROLES, credential.side) || credential.sideLabel !== SIDE_ROLES[credential.side]) {
    throw new Error('本侧凭证的侧别身份不符');
  }
  validateAttestation({
    side: credential.side,
    deviceId: credential.deviceId,
    episodeId: credential.episodeId,
    issuer: credential.issuer,
    note: credential.note,
  });
  if (typeof credential.sha256 !== 'string' || !HASH.test(credential.sha256)) {
    throw new Error('本侧凭证摘要格式无效');
  }
  const { sha256, ...unsigned } = credential;
  if (documentHash(unsigned) !== sha256) {
    throw new Error('本侧凭证内容摘要不符');
  }
  if (expectedHash !== undefined && expectedHash !== sha256) {
    throw new Error('本侧凭证与接收方持有的摘要不匹配');
  }
  const inner = verifyHandover(credential.handover);
  if (inner.caseId !== credential.caseId) {
    throw new Error('本侧凭证案件标识与内封移交包不符');
  }
  return sideCredentialReceipt(credential, inner);
}

export async function readSideCredentialFile(path, expectedHash) {
  const absolute = resolve(path);
  const bytes = await boundedFile(dirname(absolute), basename(absolute), SIDE_CREDENTIAL_BYTES);
  const credential = jsonBytes(bytes, '本侧凭证');
  const receipt = verifySideCredential(credential, expectedHash);
  return { credential, receipt };
}

export async function verifySideCredentialFile(path, expectedHash) {
  const { receipt } = await readSideCredentialFile(path, expectedHash);
  return receipt;
}
