# Runbook

## Local development
```bash
docker compose up -d                 # PostgreSQL + Mailpit
cp .env.example .env                # fill dev-only values (never commit real secrets)
# Generate peppers/DEK: openssl rand -base64 32
cd server && mvn spring-boot:run
```
- Mailpit UI: http://localhost:8025 · SMTP: localhost:1025
- Health: `GET /actuator/health` · Readiness: `GET /actuator/health/readiness`
- Tests: `cd server && mvn test` (Testcontainers + GreenMail), `cd client && node --test`
- Client build hash: `cd client && node build/assemble.mjs` (prints SHA-256 of message.html)

## Production (Google Cloud, europe-west4) — phase 8 files, not executed during build
Deployment template: `deploy/main.tf` (Cloud Run, Cloud SQL private IP, VPC connector,
Cloud NAT, Secret Manager, KMS envelope key, Cloud Scheduler). Review before applying:

```bash
cd deploy
terraform init
terraform plan -var="project_id=<your-gcp-project>" -var="image=<artifact-registry-image>"
terraform apply   # only with your explicit approval and credentials
```

### Steps to go live
1. Create GCP project + Artifact Registry; build and push the image from `Dockerfile`.
2. Create Secret Manager secrets listed in `deploy/main.tf` (peppers, PQ API key, OAuth
   secrets, system SMTP credentials, DB password). Generate peppers with `openssl rand -base64 32`.
3. Create the KMS key ring/key for envelope DEK wrapping; grant Cloud Run's service account
   KMS decrypt + Secret Manager access.
4. Set `PQ_API_BASE_URL`/`PQ_API_KEY` to your real PQ API (HttpPqKeyService is currently a
   fail-closed stub — **sending and releasing will fail closed until it is implemented**).
5. Supply real Google/Facebook OAuth credentials and set `OAUTH_ENABLED=true`,
   `GOOGLE_CLIENT_ID`, `FACEBOOK_CLIENT_ID`.
6. Create the admin account: register a verified user, set its email in `ADMIN_EMAIL`
   (bootstrap promotes it) and enable TOTP — admin area requires TOTP.
7. Configure DNS for `cryptomail.pqsign.nl`: Cloud Run custom domain mapping, plus
   **DKIM/SPF/DMARC records for your sending domains** (placeholder — required for deliverability).
8. Implement the `/api/internal/cleanup` endpoint + shared token if you prefer Cloud Scheduler
   over the built-in `@Scheduled` cleanup job (choose one, not both).
9. Verify: health/readiness endpoints, registration → verification mail → login → SMTP profile
   (587 STARTTLS or 465 implicit TLS only) → send → recipient access → revoke.
10. Rollback: redeploy the previous image; Flyway migrations are additive — take a Cloud SQL
    backup before destructive changes.

### Operational notes
- IP addresses are purged after 7 days by the cleanup job; rate-limit counters live in PostgreSQL.
- Behind the Cloud Run load balancer, configure trusted proxy handling for client IPs carefully.
- Structured JSON logging should be enabled via logback config in production (placeholder);
  never log keys, tokens, passwords, plaintext addresses or message content.
