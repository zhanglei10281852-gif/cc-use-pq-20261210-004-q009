import { resolve } from 'node:path';
import { CaseStore } from '../case/store.js';
import { writeSealedDocument } from '../case/write.js';
import {
  DEFAULT_SIDE_NOTE,
  SIDE_CREDENTIAL_BYTES,
  buildSideCredential,
  readSideCredentialFile,
  verifySideCredential,
} from './credential.js';

// Issue a side credential from a fully reviewed side case. Re-issuing to the
// same path with identical content returns the existing receipt; a different
// document at that path is rejected rather than overwritten.
export async function issueSideCredential(options) {
  const {
    root,
    caseId,
    destination,
    side,
    deviceId,
    episodeId,
    issuer = 'monitor-crew',
    note = DEFAULT_SIDE_NOTE,
  } = options;
  const store = new CaseStore(root);
  const handover = await store.sealCase(caseId);
  const credential = buildSideCredential({ side, deviceId, episodeId, issuer, note, handover });
  const path = resolve(destination);
  try {
    await writeSealedDocument(path, credential, SIDE_CREDENTIAL_BYTES);
  } catch (error) {
    if (error?.code !== 'EEXIST') {
      throw error;
    }
    const existing = await readSideCredentialFile(path);
    if (existing.credential.sha256 !== credential.sha256) {
      throw new Error('本侧凭证路径已存在不同内容，不得覆盖');
    }
    return existing.receipt;
  }
  return verifySideCredential(credential);
}
