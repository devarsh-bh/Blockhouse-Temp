# Vault Policies for Hummingbot Infrastructure

# Policy for ClientA - Full access to ClientA secrets
path "secret/data/ClientA/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "secret/metadata/ClientA/*" {
  capabilities = ["list", "read"]
}

# Policy for ClientB - Full access to ClientB secrets
path "secret/data/ClientB/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "secret/metadata/ClientB/*" {
  capabilities = ["list", "read"]
}

# Policy for Signing Service - Read access to all secrets and wrapping capabilities
path "secret/data/*" {
  capabilities = ["read", "list"]
}

path "secret/metadata/*" {
  capabilities = ["list", "read"]
}

path "sys/wrapping/wrap" {
  capabilities = ["update"]
}

path "sys/wrapping/unwrap" {
  capabilities = ["update"]
}

# Policy for Hummingbot Development - Broader access for development
path "secret/data/*" {
  capabilities = ["read", "list"]
}

path "secret/metadata/*" {
  capabilities = ["list", "read"]
}

# Policy for Vault Administration - Full access (use with caution)
path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
