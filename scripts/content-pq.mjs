import { createPrivateKey, sign } from 'node:crypto';

// FIPS 204 context, in addition to the legacy message's namespace and Ed25519 key ID.
export const CONTENT_PQ_CONTEXT = Buffer.from('voyager-content:ML-DSA-65:v1');

export function parsePqSigningKey(value) {
  if (value === undefined || value === '') return undefined;
  // Never include secret material (including JSON parse errors) in diagnostics.
  try {
    const parsed = JSON.parse(value);
    if (!parsed || typeof parsed.keyId !== 'string' || !/^[a-z0-9-]{1,100}$/.test(parsed.keyId) || typeof parsed.privateKey !== 'string') throw new Error();
    const privateKey = createPrivateKey(parsed.privateKey);
    if (privateKey.asymmetricKeyType !== 'ml-dsa-65') throw new Error();
    return { keyId: parsed.keyId, privateKey };
  } catch { throw new Error('Invalid ML-DSA signing secret.'); }
}

export function signPqCatalog(message, key) {
  if (key.privateKey.asymmetricKeyType !== 'ml-dsa-65') throw new Error('Catalog requires an ML-DSA-65 key.');
  return [{ alg: 'ML-DSA-65', keyId: key.keyId, signature: sign(null, message, { key: key.privateKey, context: CONTENT_PQ_CONTEXT }).toString('base64') }];
}
