package nl.pqsign.cryptomail.mail;

import java.util.Locale;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.MessageSource;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

/** System mail (account verification, password reset). Credentials come from environment only. */
@Service
public class SystemMailService {

    private final JavaMailSender mailSender;
    private final MessageSource messages;
    private final String from;
    private final String baseUrl;

    public SystemMailService(JavaMailSender mailSender, MessageSource messages,
            @Value("${app.mail.from:noreply@cryptomail.pqsign.nl}") String from,
            @Value("${app.base-url}") String baseUrl) {
        this.mailSender = mailSender;
        this.messages = messages;
        this.from = from;
        this.baseUrl = baseUrl;
    }

    public void sendVerificationEmail(String to, String rawToken, Locale locale) {
        send(to, "mail.verifySubject", locale,
            "Verify your Cryptomail account:\n\n" + baseUrl + "/verify-email?token=" + rawToken
                + "\n\nThis link is valid for 24 hours. If you did not create an account, ignore this email.");
    }

    public void sendPasswordResetEmail(String to, String rawToken, Locale locale) {
        send(to, "mail.resetSubject", locale,
            "Reset your Cryptomail password:\n\n" + baseUrl + "/reset-password?token=" + rawToken
                + "\n\nThis link is valid for 1 hour. If you did not request this, ignore this email.");
    }

    /** Recipient login mail for the access flow (brief section 5). Plaintext address is transient. */
    public void sendAccessEmail(String to, String rawToken, String senderName, Locale locale) {
        send(to, "mail.accessSubject", locale,
            (senderName != null && !senderName.isBlank() ? senderName : "A Cryptomail sender")
                + " sent you an encrypted message.\n\n" + baseUrl + "/access/confirm?token=" + rawToken
                + "\n\nIf you did not request this, ignore this email.");
    }

    private void send(String to, String subjectKey, Locale locale, String text) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject(messages.getMessage(subjectKey, null, locale));
        message.setText(text);
        mailSender.send(message);
    }
}
