output "project_id" {
  value = google_project.lab.project_id
}

output "project_number" {
  value = google_project.lab.number
}

output "bucket_name" {
  value = google_storage_bucket.public_empty.name
}

output "overprivileged_service_account_email" {
  value = google_service_account.overprivileged.email
}
