# Vault Configuration for Secure Key Management

# Storage backend - using file storage for development
# In production, use Consul, etcd, or cloud storage
storage "file" {
  path = "/vault/data"
}

# Listener configuration
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = false
  tls_cert_file = "/vault/certs/vault.crt"
  tls_key_file = "/vault/certs/vault.key"
  tls_min_version = "tls12"
  // tls_cipher_suites = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
}

# API address
api_addr = "https://vault:8200"
cluster_addr = "https://vault:8201"

# UI configuration
ui = true

# Logging
log_level = "INFO"
log_format = "json"

# Audit logging
audit_device "file" {
  path = "/vault/logs/audit.log"
  log_raw = false
  hmac_accessor = true
  log_requests = true
  log_response = true
}

# Seal configuration for KMS auto-unseal (get region and keyid from environment)
seal "awskms" {
  region     = "eu-west-2"
  kms_key_id = "alias/vault-unseal"
  endpoint   = "https://kms.eu-west-2.amazonaws.com"
}

# High availability configuration
ha_storage "consul" {
  address = "consul:8500"
  path    = "vault/"
  service = "vault"
  service_tags = "vault"
  service_address = "vault"
  disable_clustering = false
}

# Performance tuning
max_lease_ttl = "720h"
default_lease_ttl = "168h"

# Security settings
disable_mlock = false
disable_cache = false

// # Telemetry
// telemetry {
//   prometheus_retention_time = "30s"
//   disable_hostname = false
//   enable_hostname_label = true
// }
