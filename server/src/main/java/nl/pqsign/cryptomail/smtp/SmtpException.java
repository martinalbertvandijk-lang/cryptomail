package nl.pqsign.cryptomail.smtp;

/** Safe-to-show SMTP failure. Never includes credentials or profile secrets. */
public class SmtpException extends RuntimeException {

    public SmtpException(String message) {
        super(message);
    }

    public SmtpException(String message, Throwable cause) {
        super(message, cause);
    }
}
