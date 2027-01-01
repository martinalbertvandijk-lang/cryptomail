package nl.pqsign.cryptomail.pq;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import nl.pqsign.cryptomail.security.HkdfService;

/**
 * Default PQ implementation on the JDK 25 native ML-KEM-768 / ML-DSA-65 / X25519.
 * The ML-DSA key is a SERVICE key generated at startup for dev; production loads it from
 * Secret Manager/KMS (placeholder, phase 8) — it is never a user key and never leaves the server.
 *
 * Client public key wire format v1: base64(X.509 ML-KEM-768 public key) + "." + base64(X.509 X25519 public key).
 * Wrap: hybrid ML-KEM-768 encapsulation + X25519 ECDH, combined via HKDF-SHA256
 * (info "cryptomail/v1/wrap"), then AES-256-GCM of key part B.
 */
public class LocalPqKeyService implements PqKeyService {

    public static final String SIGNATURE_ALGORITHM = "ML-DSA-65";
    public static final String KEM_ALGORITHM = "ML-KEM-768+X25519";

    private final KeyPair signingKeyPair;
    private final String keyId;

    public LocalPqKeyService() {
        try {
            this.signingKeyPair = KeyPairGenerator.getInstance(SIGNATURE_ALGORITHM).generateKeyPair();
            this.keyId = SIGNATURE_ALGORITHM + "-" + fingerprint(signingKeyPair.getPublic().getEncoded())
                .substring(0, 12);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("JDK PQ algorithms unavailable", e);
        }
    }

    @Override
    public byte[] sign(byte[] data) {
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initSign(signingKeyPair.getPrivate());
            signature.update(data);
            return signature.sign();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    public boolean verify(byte[] data, byte[] signatureBytes, PublicKey publicKey) {
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(data);
            return signature.verify(signatureBytes);
        } catch (java.security.GeneralSecurityException e) {
            return false;
        }
    }

    public PublicKey signingPublicKey() {
        return signingKeyPair.getPublic();
    }

    @Override
    public List<PqPublicKey> publicKeys() {
        String publicKeyBase64 = Base64.getEncoder().encodeToString(signingKeyPair.getPublic().getEncoded());
        return List.of(new PqPublicKey(keyId, SIGNATURE_ALGORITHM, publicKeyBase64,
            fingerprint(signingKeyPair.getPublic().getEncoded())));
    }

    @Override
    public WrappedKey kemWrap(String clientPublicKey, byte[] plaintext) {
        try {
            String[] parts = clientPublicKey.split("\\.", -1);
            if (parts.length != 2) {
                throw new IllegalArgumentException("client public key must be <mlkem-b64>.<x25519-b64>");
            }
            Base64.Decoder decoder = Base64.getDecoder();
            PublicKey mlkemPublic = KeyFactory.getInstance("ML-KEM-768")
                .generatePublic(new X509EncodedKeySpec(decoder.decode(parts[0])));
            PublicKey x25519Public = KeyFactory.getInstance("X25519")
                .generatePublic(new X509EncodedKeySpec(decoder.decode(parts[1])));

            // Hybrid step 1: ML-KEM-768 encapsulation to the recipient tab's public key.
            var encapsulated = javax.crypto.KEM.getInstance("ML-KEM-768")
                .newEncapsulator(mlkemPublic).encapsulate();
            byte[] kemShared = encapsulated.key().getEncoded();
            byte[] kemCiphertext = encapsulated.encapsulation();

            // Hybrid step 2: ephemeral X25519 ECDH with the recipient tab's public key.
            KeyPair ephemeralX = KeyPairGenerator.getInstance("X25519").generateKeyPair();
            KeyAgreement agreement = KeyAgreement.getInstance("X25519");
            agreement.init(ephemeralX.getPrivate());
            agreement.doPhase(x25519Public, true);
            byte[] xShared = agreement.generateSecret();

            byte[] wrappingKey = HkdfService.derive(
                concat(kemShared, xShared),
                concat(kemCiphertext, ephemeralX.getPublic().getEncoded()),
                "cryptomail/v1/wrap".getBytes(java.nio.charset.StandardCharsets.UTF_8), 32);

            byte[] nonce = new byte[12];
            new java.security.SecureRandom().nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(wrappingKey, "AES"),
                new GCMParameterSpec(128, nonce));
            byte[] ciphertext = cipher.doFinal(plaintext);

            Base64.Encoder encoder = Base64.getEncoder();
            return new WrappedKey(KEM_ALGORITHM, encoder.encodeToString(kemCiphertext),
                encoder.encodeToString(ephemeralX.getPublic().getEncoded()),
                encoder.encodeToString(nonce), encoder.encodeToString(ciphertext));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("KEM wrap failed", e);
        }
    }

    private static String fingerprint(byte[] publicKeyEncoded) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(publicKeyEncoded);
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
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
