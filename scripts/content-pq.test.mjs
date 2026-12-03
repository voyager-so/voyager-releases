import { generateKeyPairSync, verify, createPublicKey } from 'node:crypto';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, rm, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signCatalog, verifyCatalog, publishContent } from './content-publisher.mjs';
import { parsePqSigningKey, CONTENT_PQ_CONTEXT } from './content-pq.mjs';
import { provisionContentKey } from './content-keygen.mjs';

const ed = generateKeyPairSync('ed25519');
const pq = generateKeyPairSync('ml-dsa-65');
const secret = JSON.stringify({ keyId: 'pq-fixture', privateKey: pq.privateKey.export({ type: 'pkcs8', format: 'pem' }) });
const catalog = { schemaVersion: 1, catalogSequence: 1, publishedAt: '2026-12-02T00:00:00Z', expiresAt: '2026-12-09T00:00:00Z', entries: [], releases: [], revoked: [] };

function verifyPq(envelope, namespace, publicKey) {
  return verify(null, Buffer.concat([Buffer.from(`voyager-content:v1:${namespace}:${envelope.keyId}\0`), Buffer.from(envelope.payload, 'base64')]), { key: publicKey, context: CONTENT_PQ_CONTEXT }, Buffer.from(envelope.pqSignatures[0].signature, 'base64'));
}

test('optional secret preserves legacy signing; dual signatures bind the exact same message and context', () => {
  const old = signCatalog(catalog, 'skills', ed.privateKey, 'fixture');
  assert.equal(old.pqSignatures, undefined);
  const dual = signCatalog(catalog, 'skills', ed.privateKey, 'fixture', parsePqSigningKey(secret));
  assert.deepEqual(verifyCatalog(dual, 'skills', ed.publicKey, 'fixture'), catalog);
  assert.equal(dual.signature, old.signature);
  assert.equal(verifyPq(dual, 'skills', pq.publicKey), true);
  assert.equal(verifyPq(dual, 'techniques', pq.publicKey), false);
  assert.equal(verifyPq({ ...dual, payload: Buffer.from('{}').toString('base64') }, 'skills', pq.publicKey), false);
  assert.equal(verifyPq(dual, 'skills', generateKeyPairSync('ml-dsa-65').publicKey), false);
});

test('bad configured secrets fail closed with secret-free errors', () => {
  assert.equal(parsePqSigningKey(undefined), undefined);
  assert.equal(parsePqSigningKey(''), undefined);
  for (const value of ['PRIVATE_SENTINEL', '{}', JSON.stringify({ keyId: 'fixture', privateKey: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }) })]) {
    assert.throws(() => parsePqSigningKey(value), { message: 'Invalid ML-DSA signing secret.' });
  }
});

test('provisioning stores only through the callback and returns only the matching public key and ID', async () => {
  const stored = [];
  const publicInfo = await provisionContentKey(value => { stored.push(value); });
  assert.deepEqual(Object.keys(publicInfo).sort(), ['keyId', 'publicKey']);
  assert.equal(stored.length, 1);
  const key = parsePqSigningKey(stored[0]);
  assert.equal(publicInfo.keyId, key.keyId);
  assert.equal(createPublicKey(key.privateKey).export({ type: 'spki', format: 'pem' }), publicInfo.publicKey);
  await assert.rejects(provisionContentKey(() => { throw new Error('store failed'); }), /store failed/);
});

test('publisher bootstraps old catalogs and dual-signs both namespaces when configured', async () => {
  const root = await mkdtemp(join(tmpdir(), 'catalog-pq-'));
  try {
    await mkdir(join(root, 'content/v1/skills'), { recursive: true });
    await writeFile(join(root, 'content/v1/skills/catalog.json'), JSON.stringify(signCatalog(catalog, 'skills', ed.privateKey, 'fixture')));
    const options = { root, privateKey: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), pqPrivateKey: secret, action: 'refresh', now: '2026-12-03T00:00:00Z' };
    const trust = { publicKey: ed.publicKey.export({ type: 'spki', format: 'pem' }), keyId: 'fixture' };
    await publishContent(options, trust);
    for (const namespace of ['skills', 'techniques']) {
      const signed = JSON.parse(await readFile(join(root, `content/v1/${namespace}/catalog.json`), 'utf8'));
      assert.equal(verifyPq(signed, namespace, pq.publicKey), true);
      verifyCatalog(signed, namespace, ed.publicKey, 'fixture');
    }
    const before = await readFile(join(root, 'content/v1/skills/catalog.json'), 'utf8');
    await assert.rejects(publishContent({ ...options, pqPrivateKey: 'malformed' }, trust), /Invalid ML-DSA/);
    assert.equal(await readFile(join(root, 'content/v1/skills/catalog.json'), 'utf8'), before);
  } finally { await rm(root, { recursive: true, force: true }); }
});
