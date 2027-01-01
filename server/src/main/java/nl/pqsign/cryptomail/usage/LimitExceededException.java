package nl.pqsign.cryptomail.usage;

/** Server-side plan limit enforcement (brief section 8). Client checks are UX only. */
public class LimitExceededException extends RuntimeException {

    public enum Reason { MESSAGES_PER_MONTH, ATTACHMENT_SIZE, VALIDITY }

    private final Reason reason;

    public LimitExceededException(Reason reason) {
        super("plan limit exceeded: " + reason);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
