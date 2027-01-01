# Cryptomail — Google Cloud deployment (europe-west4)
# TEMPLATE ONLY (brief phase 8): do not run against a real cloud account during the build.
# Review and adapt names/IDs before applying. No resources were created by this project.

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = "europe-west4"
}

variable "project_id" { type = string }
variable "image" { type = string } # e.g. europe-west4-docker.pkg.dev/<project>/cryptomail/cryptomail:latest

# --- Database (Cloud SQL for PostgreSQL, private IP) ---
resource "google_sql_database_instance" "cryptomail" {
  name             = "cryptomail-pg"
  region           = "europe-west4"
  database_version = "POSTGRES_16"
  settings {
    tier              = "db-custom-1-3840"
    ip_configuration { ipv4_enabled = false, private_network = google_compute_network.vpc.id }
    backup_configuration { enabled = true }
  }
  deletion_protection = true
}

resource "google_sql_database" "cryptomail" {
  name     = "cryptomail"
  instance = google_sql_database_instance.cryptomail.name
}

resource "google_sql_user" "cryptomail" {
  name     = "cryptomail"
  instance = google_sql_database_instance.cryptomail.name
  password = random_password.db.password
}

resource "random_password" "db" { length = 32, special = false }

# --- Network for private SQL access + Cloud NAT (outbound only; port 25 is never used) ---
resource "google_compute_network" "vpc" { name = "cryptomail-vpc" }
resource "google_compute_router" "nat" {
  name    = "cryptomail-router"
  network = google_compute_network.vpc.id
}
resource "google_compute_router_nat" "nat" {
  name                               = "cryptomail-nat"
  router                             = google_compute_router.nat.name
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

resource "google_vpc_access_connector" "connector" {
  name       = "cryptomail-connector"
  region     = "europe-west4"
  subnet {
    name = google_compute_subnetwork.connector_subnet.name
  }
}
resource "google_compute_subnetwork" "connector_subnet" {
  name          = "cryptomail-connector-subnet"
  region        = "europe-west4"
  network       = google_compute_network.vpc.id
  ip_cidr_range = "10.8.0.0/28"
}

# --- Secrets (Secret Manager). Values are set out-of-band; never in this file. ---
resource "google_secret_manager_secret" "secrets" {
  for_each = toset([
    "hmac-pepper", "password-pepper", "pq-api-key",
    "google-oauth-client-secret", "facebook-oauth-client-secret",
    "system-smtp-username", "system-smtp-password", "db-password",
  ])
  secret_id = each.key
  replication { auto {} }
}

# --- KMS key for envelope encryption (wraps the DEK; key version stored per row) ---
resource "google_kms_key_ring" "cryptomail" {
  name     = "cryptomail-ring"
  location = "europe-west4"
}
resource "google_kms_crypto_key" "envelope" {
  name     = "envelope-dek"
  key_ring = google_kms_key_ring.cryptomail.id
}

# --- Cloud Run service ---
resource "google_cloud_run_v2_service" "cryptomail" {
  name     = "cryptomail"
  location = "europe-west4"
  template {
    service_account = google_service_account.run.email
    vpc_access {
      connector = google_vpc_access_connector.connector.id
      egress    = "PRIVATE_RANGES_ONLY"
    }
    containers {
      image = var.image
      env {
        name  = "DATABASE_URL"
        value = "jdbc:postgresql:///${google_sql_database.cryptomail.name}?socketFactory=com.google.cloud.sql.postgres.SocketFactory&instanceConnectionName=${google_sql_database_instance.cryptomail.connection_name}&user=cryptomail"
      }
      env { name = "DATABASE_PASSWORD" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["db-password"].secret_id, version = "latest" } } }
      env { name = "HMAC_PEPPER" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["hmac-pepper"].secret_id, version = "latest" } } }
      env { name = "PASSWORD_PEPPER" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["password-pepper"].secret_id, version = "latest" } } }
      env { name = "KMS_KEY_ID" value = google_kms_crypto_key.envelope.id }
      env { name = "PQ_IMPLEMENTATION" value = "http" }
      env { name = "PQ_API_BASE_URL" value = "https://pq-api.example.invalid" } # TODO: real PQ API
      env { name = "PQ_API_KEY" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["pq-api-key"].secret_id, version = "latest" } } }
      env { name = "OAUTH_ENABLED" value = "true" }
      env { name = "GOOGLE_CLIENT_SECRET" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["google-oauth-client-secret"].secret_id, version = "latest" } } }
      env { name = "FACEBOOK_CLIENT_SECRET" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["facebook-oauth-client-secret"].secret_id, version = "latest" } } }
      env { name = "SYSTEM_SMTP_USERNAME" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["system-smtp-username"].secret_id, version = "latest" } } }
      env { name = "SYSTEM_SMTP_PASSWORD" value_source { secret_key_ref { secret  = google_secret_manager_secret.secrets["system-smtp-password"].secret_id, version = "latest" } } }
      env { name = "BASE_URL" value = "https://cryptomail.pqsign.nl" }
      env { name = "SMTP_ALLOW_PLAINTEXT_DEV" value = "false" } # production stays TLS-only
      env { name = "ADMIN_EMAIL" value = "admin@cryptomail.pqsign.nl" } # TODO: real admin account
      startup_probe { http_get { path = "/actuator/health/readiness", port = 8080 } }
    }
  }
}

resource "google_service_account" "run" {
  account_id   = "cryptomail-run"
  display_name = "Cryptomail Cloud Run"
}

# --- Scheduled cleanup (brief section 11): hits the protected cleanup endpoint with OIDC ---
resource "google_cloud_scheduler_job" "cleanup" {
  name        = "cryptomail-cleanup"
  schedule    = "0 * * * *" # hourly; interval also configurable via CLEANUP_INTERVAL_MS
  time_zone   = "Europe/Amsterdam"
  http_target {
    http_method = "POST"
    uri         = "${google_cloud_run_v2_service.cryptomail.uri}/api/internal/cleanup"
    oidc_token { service_account_email = google_service_account.run.email }
    headers = { "X-Cleanup-Token" = "TODO-stored-in-Secret-Manager" }
  }
}

# NOTE: /api/internal/cleanup endpoint + shared cleanup token still need to be implemented
# (placeholder). Alternatively keep the @Scheduled job and disable this Scheduler resource.
