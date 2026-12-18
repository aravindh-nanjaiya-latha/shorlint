import java.security.KeyPairGenerator;
import org.bouncycastle.crypto.signers.Ed25519Signer; // expect: Ed25519/reference

class Crypto {
    /**
     * Uses KeyPairGenerator.getInstance("RSA") under the hood.
     */
    KeyPair rsa() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: RSA-4096/use
        kpg.initialize(4096);
        return kpg.generateKeyPair();
    }

    byte[] sign(byte[] m) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // expect: ECDSA/use
        Ed25519Signer signer = new Ed25519Signer(); // expect: Ed25519/use
        KeyAgreement ka = KeyAgreement.getInstance("X25519"); // expect: X25519/use
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return s.sign();
    }
}
