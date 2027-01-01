package nl.pqsign.cryptomail.pq;

/** PQ service unavailable: sending and releasing fail closed with a clear message (brief section 6). */
public class PqUnavailableException extends RuntimeException {

    public PqUnavailableException(String message) {
        super(message);
    }

    public PqUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
