import { analyzeBundle } from '../case/analysis.js';
import { documentHash } from '../case/review.js';
import { readSideCredentialFile } from './credential.js';

const DIMENSIONS = [
  ['manifestHash', '采集声明'],
  ['session', '设备运行会话'],
  ['coverage', '采集覆盖'],
  ['images', '映像清单'],
  ['incidents', '停机证据'],
  ['diagnostics', '取证诊断'],
  ['policy', '保护策略'],
];

// Re-verify a side credential and replay its own original capture package.
// One side credential is never compared against another side's bundle.
export async function auditSideCredential(credentialPath, bundlePath, expectedHash) {
  const { credential, receipt } = await readSideCredentialFile(credentialPath, expectedHash);
  const replay = await analyzeBundle(bundlePath);
  const recorded = credential.handover.body.analysis;
  if (recorded.caseId !== replay.caseId || recorded.station !== replay.station) {
    throw new Error('被核验采集与本侧凭证的案件或站点不同');
  }
  for (const [key, label] of DIMENSIONS) {
    if (documentHash(recorded[key]) !== documentHash(replay[key])) {
      throw new Error(`本侧凭证中的${label}与采集重放不符`);
    }
  }
  if (documentHash(recorded) !== documentHash(replay)) {
    throw new Error('本侧凭证案件分析与采集重放的格式或内容不符');
  }
  return {
    ...receipt,
    captureSha256: replay.coverage.sha256,
    manifestSha256: replay.manifestHash,
    replayedEvents: replay.coverage.events,
  };
}
