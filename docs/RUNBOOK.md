# Runbook

TODO(phase 8): full Google Cloud runbook — Cloud Run (europe-west4), Cloud SQL for PostgreSQL,
Secret Manager layout, Cloud KMS key rings, Cloud Scheduler jobs, Cloud NAT, DNS/DKIM/SPF/DMARC
for cryptomail.pqsign.nl, rollback and incident procedures.

No commands in this document may be run against a real cloud account during the build
(brief phase 8); deployment files are delivered as gcloud scripts or Terraform only.

## Local development (available now)
```bash
docker compose up -d                 # PostgreSQL + Mailpit
# Mailpit UI: http://localhost:8025, SMTP: localhost:1025
export DATABASE_URL=jdbc:postgresql://localhost:5432/cryptomail
export DATABASE_USER=cryptomail
export DATABASE_PASSWORD=cryptomail-dev-only
export HMAC_PEPPER=<dev-pepper>      # generate: openssl rand -base64 32
export PASSWORD_PEPPER=<dev-pepper>
export ENVELOPE_DEK_BASE64=<dev-dek> # generate: openssl rand -base64 32
cd server && mvn spring-boot:run
```
Health: `GET /actuator/health`, readiness: `GET /actuator/health/readiness`.
