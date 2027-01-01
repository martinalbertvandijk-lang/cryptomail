package nl.pqsign.cryptomail;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import nl.pqsign.cryptomail.pq.PqKeyService;
import nl.pqsign.cryptomail.security.HkdfService;

/** Simulates the recipient tab: ephemeral ML-KEM-768 + X25519 keypair and hybrid unwrap of key part B. */
public class HybridTestClient {

    private final KeyPair mlkem;
    private final KeyPair x25519;

    private HybridTestClient(KeyPair mlkem, KeyPair x25519) {
        this.mlkem = mlkem;
        this.x25519 = x25519;
    }

    public static HybridTestClient create() throws Exception {
        return new HybridTestClient(
            KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair(),
            KeyPairGenerator.getInstance("X25519").generateKeyPair());
    }

    /** Wire format v1: base64(X.509 ML-KEM public key) + "." + base64(X.509 X25519 public key). */
    public String publicKey() {
        return Base64.getEncoder().encodeToString(mlkem.getPublic().getEncoded()) + "."
            + Base64.getEncoder().encodeToString(x25519.getPublic().getEncoded());
    }

    public byte[] unwrap(PqKeyService.WrappedKey wrapped) throws Exception {
        Base64.Decoder decoder = Base64.getDecoder();
        byte[] kemCiphertext = decoder.decode(wrapped.kemCiphertext());
        byte[] kemShared = javax.crypto.KEM.getInstance("ML-KEM-768")
            .newDecapsulator(mlkem.getPrivate()).decapsulate(kemCiphertext).getEncoded();

        PublicKey serverX25519 = KeyFactory.getInstance("X25519")
            .generatePublic(new X509EncodedKeySpec(decoder.decode(wrapped.ephemeralPublicKey())));
        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(x25519.getPrivate());
        agreement.doPhase(serverX25519, true);
        byte[] xShared = agreement.generateSecret();

        byte[] wrappingKey = HkdfService.derive(concat(kemShared, xShared),
            concat(kemCiphertext, serverX25519.getEncoded()),
            "cryptomail/v1/wrap".getBytes(StandardCharsets.UTF_8), 32);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(wrappingKey, "AES"),
            new GCMParameterSpec(128, decoder.decode(wrapped.nonce())));
        return cipher.doFinal(decoder.decode(wrapped.ciphertext()));
    }

    private static byte[] concat(byte[]... arrays) {
        int length = 0;
        for (byte[] a : arrays) {
            length += a.length;
        }
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] a : arrays) {
            System.arraycopy(a, 0, out, offset, a.length);
            offset += a.length;
        }
        return out;
    }
}
