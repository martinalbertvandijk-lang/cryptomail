package nl.pqsign.cryptomail.smtp;

import java.util.List;
import java.util.Properties;
import java.util.UUID;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.usage.UsageService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.stereotype.Service;

/**
 * Sender SMTP profiles. Passwords are recoverable (the server must log in to SMTP) and therefore
 * stored envelope-encrypted (invariant 6); they are never returned to clients or logged.
 * Production requires 587 STARTTLS or 465 implicit TLS with certificate validation.
 */
@Service
public class SmtpProfileService {

    /** View returned to clients: deliberately contains no password material. */
    public record SmtpProfileView(UUID id, String host, int port, String securityMode, String username,
            String fromAddress, boolean hasPassword) {}

    /** Live SMTP sender + from-address, built in memory only (password decrypted transiently). */
    public record SmtpAccount(JavaMailSenderImpl sender, String fromAddress) {}

    private final JdbcTemplate jdbc;
    private final EnvelopeEncryptionService crypto;
    private final UsageService usage;
    private final boolean allowPlaintextDev;

    public SmtpProfileService(JdbcTemplate jdbc, EnvelopeEncryptionService crypto, UsageService usage,
            @Value("${app.smtp.allow-plaintext-dev:false}") boolean allowPlaintextDev) {
        this.jdbc = jdbc;
        this.crypto = crypto;
        this.usage = usage;
        this.allowPlaintextDev = allowPlaintextDev;
    }

    public static void validate(String host, int port, String securityMode, boolean allowPlaintext) {
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("SMTP host is required");
        }
        if (allowPlaintext) {
            return; // test/dev only (decision D14)
        }
        boolean startTls = "STARTTLS".equals(securityMode);
        boolean implicitTls = "IMPLICIT_TLS".equals(securityMode);
        if (port == 587 && startTls) {
            return;
        }
        if (port == 465 && implicitTls) {
            return;
        }
        throw new IllegalArgumentException("SMTP requires port 587 with STARTTLS or 465 with implicit TLS");
    }

    public SmtpProfileView save(UUID userId, UUID profileId, String host, int port, String securityMode,
            String username, String password, String fromAddress) {
        validate(host, port, securityMode, allowPlaintextDev);
        if (fromAddress == null || fromAddress.isBlank()) {
            throw new IllegalArgumentException("from-address is required");
        }
        byte[] encrypted = (password != null && !password.isBlank()) ? crypto.encryptString(password) : null;
        UUID id = profileId != null ? profileId : UUID.randomUUID();
        if (profileId == null) {
            jdbc.update("INSERT INTO smtp_profiles (id, user_id, host, port, security_mode, username, password_enc, from_address) "
                    + "VALUES (?,?,?,?,?,?,?,?)",
                id, userId, host, port, securityMode, username, encrypted, fromAddress);
        } else {
            if (encrypted != null) {
                jdbc.update("UPDATE smtp_profiles SET host=?, port=?, security_mode=?, username=?, password_enc=?, from_address=?, updated_at=now() WHERE id=? AND user_id=?",
                    host, port, securityMode, username, encrypted, fromAddress, id, userId);
            } else {
                jdbc.update("UPDATE smtp_profiles SET host=?, port=?, security_mode=?, username=?, from_address=?, updated_at=now() WHERE id=? AND user_id=?",
                    host, port, securityMode, username, fromAddress, id, userId);
            }
        }
        return view(id);
    }

    public List<SmtpProfileView> list(UUID userId) {
        return jdbc.query("SELECT id FROM smtp_profiles WHERE user_id = ? ORDER BY created_at",
            (rs, rowNum) -> view(rs.getObject("id", UUID.class)), userId);
    }

    public SmtpProfileView view(UUID id) {
        return jdbc.query("SELECT * FROM smtp_profiles WHERE id = ?", (rs, rowNum) -> new SmtpProfileView(
                rs.getObject("id", UUID.class), rs.getString("host"), rs.getInt("port"),
                rs.getString("security_mode"), rs.getString("username"), rs.getString("from_address"),
                rs.getBytes("password_enc") != null), id).stream().findFirst().orElseThrow();
    }

    /** Builds a live sender for a stored profile; the password exists only in this in-memory object. */
    public SmtpAccount accountFor(UUID userId, UUID profileId) {
        var row = jdbc.queryForMap("SELECT * FROM smtp_profiles WHERE id = ? AND user_id = ?", profileId, userId);
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost((String) row.get("host"));
        sender.setPort((Integer) row.get("port"));
        String username = (String) row.get("username");
        sender.setUsername(username);
        byte[] passwordEnc = (byte[]) row.get("password_enc");
        if (passwordEnc != null) {
            sender.setPassword(crypto.decryptString(passwordEnc)); // in memory only, never logged
        }
        String mode = (String) row.get("security_mode");
        Properties props = sender.getJavaMailProperties();
        props.setProperty("mail.smtp.auth", String.valueOf(username != null && !username.isBlank()));
        props.setProperty("mail.smtp.starttls.enable", String.valueOf("STARTTLS".equals(mode)));
        props.setProperty("mail.smtp.ssl.enable", String.valueOf("IMPLICIT_TLS".equals(mode)));
        props.setProperty("mail.smtp.connectiontimeout", "10000");
        props.setProperty("mail.smtp.timeout", "10000");
        props.setProperty("mail.smtp.writetimeout", "10000");
        return new SmtpAccount(sender, (String) row.get("from_address"));
    }

    /** Sends a test email through the stored profile. TLS and certificate validation stay mandatory. */
    public void sendTestEmail(UUID userId, UUID profileId, String to) {
        SmtpAccount account = accountFor(userId, profileId);
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(account.fromAddress());
        message.setTo(to);
        message.setSubject("Cryptomail SMTP test");
        message.setText("This is a test email sent through your Cryptomail SMTP profile.");
        try {
            account.sender().send(message);
        } catch (MailException e) {
            usage.recordSmtpFailure(userId);
            // Safe message: no credentials, no stack trace details.
            throw new SmtpException("Could not deliver the test email via the configured SMTP server "
                + "(connection or authentication failed)", e);
        }
    }
}
