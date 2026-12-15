// Compare the public TypeScript package with the Go host using deterministic inputs: the keys of
// recovery phrases and of seeds, the sign-in message, and message signatures, which the Go side
// verifies (the TypeScript module signs but does not verify ML-DSA-65 signatures).
import { readFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
const root = resolve(process.env.SDK_TYPESCRIPT_DIR);
const id = await import(pathToFileURL(join(root, 'build/test/dist/node/id.js')));
const profile = id.profiles.idDevnet({ relays: ['http://127.0.0.1:4003/api'] });
const network = {
  name: 'iceroot-devnet', chainId: 27668, hrp: 'tice',
  genesisHash: '5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5',
  epoch: '2026-01-01T00:00:00Z', token: { symbol: 'ROOT', decimals: 18 }, slip44: 1,
};
const chain = id.IdChain.load(profile, network);
const phrase = 'abandon '.repeat(23) + 'art';
// Project the TypeScript activity into the Go history row's vocabulary.
function fixture(name) {
  const file = new URL(`../testdata/v2/sealed-v1/${name}.json`, import.meta.url);
  return JSON.parse(readFileSync(file, 'utf8'));
}
const views = [fixture('block-transaction.sealed').transaction,
  ...fixture('search.mixed').transactions.map(entry => entry.transaction)];
for (const view of views) {
  const row = id.readActivity(view);
  const { detail } = row;
  if (!Number.isSafeInteger(Number(row.nonce))) throw new Error('unexpected fixture nonce');
  let label, lines;
  if (detail.kind === 'transfer') {
    label = 'send';
    lines = detail.outputs.map(({ address, amount }) => ({
      role: 'recipient', address, asset: detail.asset, amount: amount.toString(),
    }));
  } else if (detail.kind === 'second-key-register') {
    label = 'register second key';
    lines = [{ role: 'key', note: detail.keyId }];
  } else {
    throw new Error(`unexpected history operation ${row.kind}`);
  }
  console.log(JSON.stringify({
    kind: 'activity', size: row.size, witnessStatus: row.witnessStatus,
    witnessDigest: row.witnessDigest, carriedKey: row.carriedKey,
    activity: {
      id: row.id, kind: row.kind, label, sender: row.sender,
      nonce: Number(row.nonce), fee: row.fee.toString(), memo: row.memo, lines,
    },
  }));
}
const count = 200;
for (let i = 0; i < count; i++) {
  const passphrase = `cross-language ${i} café`;
  const derived = id.IdKey.fromPhrase(phrase, profile, { account: i % 4, index: i, passphrase });
  console.log(JSON.stringify({ kind: 'phrase', phrase, account: i % 4, index: i, passphrase, address: derived.address('tice'), publicKey: derived.publicKey, path: derived.path }));
  derived.release();
  const seed = createHash('sha256').update(`cross-language seed ${i}`).digest();
  const key = id.IdKey.fromSeed(new Uint8Array(seed));
  const message = `message ${i} 冰根`;
  const signed = id.IdMessages.sign(key, chain, message);
  console.log(JSON.stringify({ kind: 'signature', seed: seed.toString('hex'), message, address: key.address('tice'), publicKey: key.publicKey, signed }));
  const issuedAt = 1_790_426_096 + 7 * i;
  const nonce = createHash('sha256').update(`nonce ${i}`).digest('hex');
  const text = id.IdSignIn.build(chain, {
    origin: 'https://validators.example', publicKey: key.publicKey, nonce,
    issuedAt: new Date(issuedAt * 1000), expiresAt: new Date((issuedAt + 300) * 1000),
  });
  console.log(JSON.stringify({ kind: 'signin', seed: seed.toString('hex'), origin: 'https://validators.example', nonce, issuedAt, expiresAt: issuedAt + 300, message: text }));
  key.release();
}
