import { createHash, generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// The callback receives private material only to store it; the return value is public-only.
export async function provisionContentKey(store) {
  const pair = generateKeyPairSync('ml-dsa-65');
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' });
  const keyId = `voyager-content-mldsa65-${createHash('sha256').update(publicKey).digest('hex').slice(0, 24)}`;
  await store(JSON.stringify({ keyId, privateKey: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }) }));
  return { keyId, publicKey };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3 || process.argv[2] !== '--store-github-secret') throw new Error('Usage: node scripts/content-keygen.mjs --store-github-secret (requires coordinated production key approval)');
  const publicKey = await provisionContentKey(secret => {
    const result = spawnSync('gh', ['secret', 'set', 'VOYAGER_CONTENT_ML_DSA_KEY', '--repo', 'voyager-so/voyager-releases'], { input: secret, stdio: ['pipe', 'ignore', 'ignore'] });
    if (result.error || result.status !== 0) throw new Error('GitHub secret storage failed; no public key emitted.');
  });
  console.log(JSON.stringify(publicKey));
}
