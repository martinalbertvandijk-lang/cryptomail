package nl.pqsign.cryptomail.pq;

import java.util.List;

/**
 * Post-quantum service contract (brief section 6).
 * The ML-DSA key is a SERVICE key (signs ciphertext-bundle hashes and client releases),
 * never a user key. If the PQ service is down, sending and releasing must fail closed.
 */
public interface PqKeyService {

    record PqPublicKey(String keyId, String algorithm, String publicKeyBase64, String fingerprint) {}

    /** Hybrid KEM wrap result: everything the client tab needs to unwrap key part B. */
    record WrappedKey(String kemAlgorithm, String kemCiphertext, String ephemeralPublicKey,
            String nonce, String ciphertext) {}

    /** ML-DSA signature over the given bytes (typically a SHA-256 bundle hash). */
    byte[] sign(byte[] data);

    /** Current signing public key(s) with key ids and SHA-256 fingerprints (for well-known + verification). */
    List<PqPublicKey> publicKeys();

    /** Hybrid ML-KEM-768 + X25519 wrap of plaintext (key part B) to the recipient tab's public key. */
    WrappedKey kemWrap(String clientPublicKeyBase64, byte[] plaintext);
}
