package nl.pqsign.cryptomail.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Envelope encryption for recoverable secrets (SMTP passwords, TOTP secrets, key part B).
 * AES-256-GCM; DEK from ENVELOPE_DEK_BASE64 in dev, wrapped by Cloud KMS in production
 * (key version recorded per row — brief invariants 6/7, decision D4).
 * Binary format: iv[12] || ciphertext || tag[16].
 */
@Service
public class EnvelopeEncryptionService {

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    public EnvelopeEncryptionService(@Value("${app.crypto.envelope-dek-base64:}") String dekBase64) {
        if (dekBase64 == null || dekBase64.isBlank()) {
            this.key = null; // fail on first use, not on context startup
        } else {
            byte[] dek = Base64.getDecoder().decode(dekBase64);
            if (dek.length != 32) {
                throw new IllegalArgumentException("ENVELOPE_DEK_BASE64 must decode to 32 bytes");
            }
            this.key = new SecretKeySpec(dek, "AES");
        }
    }

    private SecretKeySpec key() {
        if (key == null) {
            throw new IllegalStateException("ENVELOPE_DEK_BASE64 is not configured");
        }
        return key;
    }

    public byte[] encrypt(byte[] plaintext) {
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            byte[] out = new byte[IV_BYTES + ciphertext.length];
            System.arraycopy(iv, 0, out, 0, IV_BYTES);
            System.arraycopy(ciphertext, 0, out, IV_BYTES, ciphertext.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("encryption failed", e);
        }
    }

    public byte[] decrypt(byte[] encoded) {
        try {
            byte[] iv = Arrays.copyOfRange(encoded, 0, IV_BYTES);
            byte[] ciphertext = Arrays.copyOfRange(encoded, IV_BYTES, encoded.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(TAG_BITS, iv));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("decryption failed (wrong key or tampered ciphertext)", e);
        }
    }

    public byte[] encryptString(String plaintext) {
        return encrypt(plaintext.getBytes(StandardCharsets.UTF_8));
    }

    public String decryptString(byte[] encoded) {
        return new String(decrypt(encoded), StandardCharsets.UTF_8);
    }
}
