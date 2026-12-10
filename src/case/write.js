import { randomUUID } from 'node:crypto';
import { link, mkdir, open, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';

async function syncDirectory(path) {
  const directory = await open(path, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

// Write a sealed JSON document at its final name without replacing an
// existing file. Callers handle EEXIST by reading and comparing the existing
// document, mirroring the case review store contract.
export async function writeSealedDocument(path, document, maximum) {
  const bytes = Buffer.from(JSON.stringify(document) + '\n', 'utf8');
  if (bytes.length > maximum) {
    throw new Error('凭证文件超出保存容量');
  }
  const directory = dirname(path);
  await mkdir(directory, { recursive: true });
  const staging = join(directory, `.pending-${randomUUID()}`);
  const handle = await open(staging, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await link(staging, path);
    await syncDirectory(directory);
  } finally {
    await unlink(staging).catch(() => {});
  }
  return { bytes: bytes.length };
}
