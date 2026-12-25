variable "organization_id" {
  description = "Numeric Google Cloud organization ID for the disposable project."
  type        = string
}

variable "billing_account_id" {
  description = "Billing account ID to attach to the disposable project."
  type        = string
}

variable "project_id" {
  description = "Globally unique, disposable project ID ending in -posture-lab."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{3,16}[a-z0-9]-posture-lab$", var.project_id))
    error_message = "project_id must be a valid lowercase ID ending in -posture-lab."
  }
}

variable "bucket_name" {
  description = "Globally unique name for the empty test bucket."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be a valid, globally unique bucket name."
  }
}
