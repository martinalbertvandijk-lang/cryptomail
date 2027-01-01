package nl.pqsign.cryptomail.security;

import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** RFC 5869 HKDF-SHA256 (extract + expand), used for hybrid wrap key derivation. */
public final class HkdfService {

    private HkdfService() {}

    public static byte[] derive(byte[] ikm, byte[] salt, byte[] info, int lengthBytes) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            byte[] actualSalt = salt != null && salt.length > 0 ? salt : new byte[32];
            mac.init(new SecretKeySpec(actualSalt, "HmacSHA256"));
            byte[] prk = mac.doFinal(ikm);

            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            byte[] output = new byte[0];
            byte[] previous = new byte[0];
            for (int counter = 1; output.length < lengthBytes; counter++) {
                mac.update(previous);
                mac.update(info);
                mac.update((byte) counter);
                previous = mac.doFinal();
                byte[] next = new byte[output.length + previous.length];
                System.arraycopy(output, 0, next, 0, output.length);
                System.arraycopy(previous, 0, next, output.length, previous.length);
                output = next;
            }
            byte[] result = new byte[lengthBytes];
            System.arraycopy(output, 0, result, 0, lengthBytes);
            return result;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF unavailable", e);
        }
    }
}
