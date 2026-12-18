import { generateKeyPairSync, createECDH } from 'crypto';
import nacl from 'tweetnacl';

const { publicKey } = generateKeyPairSync('rsa', { // expect: RSA-2048/use
  modulusLength: 2048,
});
const ecdh = createECDH('prime256v1'); // expect: ECDH-P-256/use
const pair = nacl.sign.keyPair(); // expect: Ed25519/use
const shared = nacl.box.before(theirPublic, mySecret); // expect: X25519/use
const key = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096 }, true, ['encrypt']); // expect: RSA-ENC/use
const token = jwt.sign(payload, secret, { algorithm: 'HS512' });
const ec = new EC('secp256k1'); // expect: EC-secp256k1/use
const total = items.reduce((a, b) => a + b.p256, 0);
