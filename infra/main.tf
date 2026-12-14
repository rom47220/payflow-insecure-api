# infra/main.tf — PayFlow GCP Infrastructure (CONTAINS DELIBERATE MISCONFIGURATIONS)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. GCS Bucket for merchant invoices & payment exports
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = var.audit_log_bucket_name
  }
}

# 2. VPC Firewall rules
resource "google_compute_network" "payflow" {
  name                    = "payflow-private"
  auto_create_subnetworks = false
}

resource "google_compute_global_address" "private_services" {
  name          = "payflow-private-services"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.payflow.id
}

resource "google_service_networking_connection" "private_services" {
  network = google_compute_network.payflow.id
  service = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [
    google_compute_global_address.private_services.name
  ]
}

resource "google_compute_firewall" "deny_ingress" {
  name          = "payflow-deny-ingress"
  network       = google_compute_network.payflow.id
  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

# 3. Cloud SQL PostgreSQL instance for PayFlow transactions
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true
  depends_on = [
    google_service_networking_connection.private_services
  ]
  settings {
    tier = "db-f1-micro"
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.payflow.id
      require_ssl     = true
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled = true
    }
  }
}

variable "audit_log_bucket_name" {
  type        = string
  description = "Bucket prive existant pour centraliser les journaux, a fournir avant un deploiement."
}