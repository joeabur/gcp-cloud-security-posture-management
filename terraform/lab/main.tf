resource "google_project" "lab" {
  name                = "GCP Posture Disposable Lab"
  project_id          = var.project_id
  org_id              = var.organization_id
  billing_account     = var.billing_account_id
  deletion_policy     = "DELETE"
  auto_create_network = false
}

locals {
  enabled_services = toset([
    "compute.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "storage.googleapis.com",
  ])
}

resource "google_project_service" "required" {
  for_each = local.enabled_services

  project            = google_project.lab.project_id
  service            = each.value
  disable_on_destroy = true
}

resource "google_storage_bucket" "public_empty" {
  name                        = var.bucket_name
  project                     = google_project.lab.project_id
  location                    = "US"
  force_destroy               = false
  uniform_bucket_level_access = false
  public_access_prevention    = "inherited"

  depends_on = [google_project_service.required["storage.googleapis.com"]]
}

resource "google_storage_bucket_iam_member" "public_reader" {
  bucket = google_storage_bucket.public_empty.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_compute_network" "lab" {
  name                    = "posture-lab-network"
  project                 = google_project.lab.project_id
  auto_create_subnetworks = false

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_firewall" "public_admin" {
  name          = "posture-lab-public-admin"
  project       = google_project.lab.project_id
  network       = google_compute_network.lab.name
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}

resource "google_compute_firewall" "public_all_ports" {
  name          = "posture-lab-public-all-ports"
  project       = google_project.lab.project_id
  network       = google_compute_network.lab.name
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "all"
  }
}

resource "google_service_account" "overprivileged" {
  project      = google_project.lab.project_id
  account_id   = "lab-overprivileged"
  display_name = "Synthetic overprivileged lab identity"

  depends_on = [google_project_service.required["iam.googleapis.com"]]
}

resource "google_project_iam_member" "overprivileged_editor" {
  project = google_project.lab.project_id
  role    = "roles/editor"
  member  = "serviceAccount:${google_service_account.overprivileged.email}"
}

resource "google_project_iam_member" "public_viewer" {
  project = google_project.lab.project_id
  role    = "roles/viewer"
  member  = "allUsers"
}
