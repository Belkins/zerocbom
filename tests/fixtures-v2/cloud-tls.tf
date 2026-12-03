# Commented-out GCP policy should NOT trigger:
# min_tls_version = "TLS_1_0"

resource "google_compute_ssl_policy" "legacy_gcp" {
  name            = "legacy-gcp-policy"
  profile         = "MODERN"
  min_tls_version = "TLS_1_1"
}

resource "azurerm_storage_account" "legacy_azure" {
  name            = "legacyazureacct"
  min_tls_version = "TLS1_2"
}
