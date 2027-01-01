package nl.pqsign.cryptomail.access;

/** Recipient access flow failure with a safe, user-presentable message. */
public class AccessException extends RuntimeException {

    public AccessException(String message) {
        super(message);
    }
}
