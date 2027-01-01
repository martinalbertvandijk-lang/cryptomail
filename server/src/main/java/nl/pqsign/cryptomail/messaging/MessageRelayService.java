package nl.pqsign.cryptomail.messaging;

import java.util.UUID;
import nl.pqsign.cryptomail.smtp.SmtpException;
import nl.pqsign.cryptomail.smtp.SmtpProfileService;
import nl.pqsign.cryptomail.usage.UsageService;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

/**
 * Relay mode (invariant 2): the server receives the already-encrypted message.html only to hand
 * it to the sender's SMTP server. It is held in memory only, streamed as a MIME attachment and
 * discarded — never written to disk, DB or logs. The recipient address is supplied transiently
 * per relay call (decision D16) and is never persisted.
 */
@Service
public class MessageRelayService {

    private final JdbcTemplate jdbc;
    private final SmtpProfileService profiles;
    private final UsageService usage;

    public MessageRelayService(JdbcTemplate jdbc, SmtpProfileService profiles, UsageService usage) {
        this.jdbc = jdbc;
        this.profiles = profiles;
        this.usage = usage;
    }

    public void relay(UUID userId, byte[] messageHtml, String recipientEmail, UUID smtpProfileId) {
        UUID profileId = smtpProfileId;
        if (profileId == null) {
            profileId = jdbc.query("SELECT id FROM smtp_profiles WHERE user_id = ? ORDER BY created_at LIMIT 1",
                (rs, rowNum) -> rs.getObject("id", UUID.class), userId).stream().findFirst()
                .orElseThrow(() -> new SmtpException("No SMTP profile configured for this account."));
        }
        SmtpProfileService.SmtpAccount account = profiles.accountFor(userId, profileId);
        try {
            var mimeMessage = account.sender().createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(mimeMessage, true, "UTF-8");
            helper.setFrom(account.fromAddress());
            helper.setTo(recipientEmail);
            helper.setSubject("Encrypted message (Cryptomail)");
            helper.setText("You received an end-to-end encrypted message. Save the attachment message.html "
                + "and open it in your browser to decrypt it.");
            helper.addAttachment("message.html", new ByteArrayResource(messageHtml));
            account.sender().send(mimeMessage);
        } catch (MailException | jakarta.mail.MessagingException e) {
            usage.recordSmtpFailure(userId);
            throw new SmtpException("Could not relay the message via the sender's SMTP server "
                + "(connection or authentication failed)", e);
        }
    }
}
