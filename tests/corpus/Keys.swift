import CryptoKit

let signingKey = P256.Signing.PrivateKey() // expect: ECDSA-P-256/use
func verify(key: P256.Signing.PublicKey) {} // expect: ECDSA-P-256/reference
let agreement = Curve25519.KeyAgreement.PrivateKey() // expect: X25519/use
let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048] // expect: RSA-2048/use
let digest = SHA256.hash(data: data)
