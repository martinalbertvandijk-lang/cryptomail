-- The TLS-only SMTP policy (587 STARTTLS / 465 implicit TLS) is enforced in
-- SmtpProfileService.validate(). The DB checks are relaxed so the documented
-- test/dev escape hatch (app.smtp.allow-plaintext-dev, decision D14) can use
-- local sinks such as GreenMail/Mailpit on other ports. Production stays strict
-- because the flag defaults to false and is environment-controlled.
ALTER TABLE smtp_profiles DROP CONSTRAINT smtp_profiles_port_check;
ALTER TABLE smtp_profiles DROP CONSTRAINT smtp_profiles_security_mode_check;
