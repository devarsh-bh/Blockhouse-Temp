#!/bin/bash

# Vault initialization and setup script
set -e

echo "Initializing Vault..."

# Wait for Vault to be ready
until vault status > /dev/null 2>&1; do
  echo "Waiting for Vault to be ready..."
  sleep 2
done

# Check if Vault is already initialized
if vault status | grep -q "Initialized.*true"; then
  echo "Vault is already initialized"
  # Check if Vault is sealed
  if vault status | grep -q "Sealed.*true"; then
    echo "Vault is sealed but should auto-unseal with KMS. Checking..."
    # Wait a moment for auto-unseal to work
    sleep 5
    if vault status | grep -q "Sealed.*false"; then
      echo "Vault auto-unsealed successfully with KMS"
    else
      echo "Warning: Vault is still sealed. KMS auto-unseal may not be working properly."
    fi
  fi
  exit 0
fi

# Initialize Vault
echo "Initializing Vault with 5 key shares and 3 key threshold..."
echo "Note: With KMS auto-unseal, Vault will automatically unseal after initialization"
vault operator init -key-shares=5 -key-threshold=3 -format=json > /vault/init.json

# Extract unseal keys and root token
UNSEAL_KEY_1=$(jq -r '.unseal_keys_b64[0]' /vault/init.json)
UNSEAL_KEY_2=$(jq -r '.unseal_keys_b64[1]' /vault/init.json)
UNSEAL_KEY_3=$(jq -r '.unseal_keys_b64[2]' /vault/init.json)
ROOT_TOKEN=$(jq -r '.root_token' /vault/init.json)

echo "Vault initialized successfully!"
echo "Root token: $ROOT_TOKEN"
echo "Unseal keys saved to /vault/init.json"

# Check if Vault is already unsealed (KMS auto-unseal)
if vault status | grep -q "Sealed.*false"; then
  echo "Vault is already unsealed (KMS auto-unseal working)"
else
  echo "Vault is sealed. Attempting manual unseal..."
  echo "Note: With KMS auto-unseal, this should not be necessary after restart"
  vault operator unseal $UNSEAL_KEY_1
  vault operator unseal $UNSEAL_KEY_2
  vault operator unseal $UNSEAL_KEY_3
fi

# Set root token
export VAULT_TOKEN=$ROOT_TOKEN

# Enable audit logging
echo "Enabling audit logging..."
vault audit enable file file_path=/vault/logs/audit.log

# Enable KV secrets engine
echo "Enabling KV secrets engine..."
vault secrets enable -version=2 -path=secret kv

# Create policies for different clients
echo "Creating client policies..."

# Policy for ClientA
vault policy write clienta-policy - <<EOF
# Allow read/write access to ClientA secrets
path "secret/data/ClientA/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

# Allow list access to ClientA directory
path "secret/metadata/ClientA/*" {
  capabilities = ["list", "read"]
}
EOF

# Policy for ClientB
vault policy write clientb-policy - <<EOF
# Allow read/write access to ClientB secrets
path "secret/data/ClientB/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

# Allow list access to ClientB directory
path "secret/metadata/ClientB/*" {
  capabilities = ["list", "read"]
}
EOF

# Policy for signing service
vault policy write signing-service-policy - <<EOF
# Allow the signing service to read all client secrets
path "secret/data/*" {
  capabilities = ["read", "list"]
}

# Allow the signing service to create response-wrapped tokens
path "sys/wrapping/wrap" {
  capabilities = ["update"]
}

# Allow the signing service to unwrap tokens
path "sys/wrapping/unwrap" {
  capabilities = ["update"]
}
EOF

# Enable AppRole auth method
echo "Enabling AppRole authentication..."
vault auth enable approle

# Create AppRole for signing service
echo "Creating AppRole for signing service..."
vault write auth/approle/role/signing-service \
  token_policies="signing-service-policy" \
  token_ttl=1h \
  token_max_ttl=4h \
  secret_id_ttl=24h

# Get role-id and secret-id for signing service
ROLE_ID=$(vault read -field=role_id auth/approle/role/signing-service/role-id)
SECRET_ID=$(vault write -field=secret_id -f auth/approle/role/signing-service/secret-id)

echo "Signing service credentials:"
echo "Role ID: $ROLE_ID"
echo "Secret ID: $SECRET_ID"

# Save credentials for signing service
cat > /vault/signing-service-credentials.json <<EOF
{
  "role_id": "$ROLE_ID",
  "secret_id": "$SECRET_ID"
}
EOF

# Enable JWT auth method for Hummingbot containers
echo "Enabling JWT authentication..."
vault auth enable jwt

# Configure JWT auth
vault write auth/jwt/config \
  bound_issuer="https://hummingbot.local" \
  jwt_validation_pubkeys="-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...your-jwt-public-key-here...
-----END PUBLIC KEY-----"

# Create JWT role for Hummingbot
vault write auth/jwt/role/hummingbot \
  role_type="jwt" \
  bound_audiences="hummingbot" \
  user_claim="sub" \
  bound_claims_type="glob" \
  bound_claims="client_id=ClientA" \
  token_policies="clienta-policy" \
  token_ttl=1h

# Enable key rotation
echo "Enabling automatic key rotation..."
vault write sys/rotate/config \
  max_versions=10 \
  min_available=3

# Create some sample secrets for testing
echo "Creating sample secrets..."
vault kv put secret/ClientA/api-key value="sample-api-key-12345"
vault kv put secret/ClientA/private-key value="sample-private-key-67890"
vault kv put secret/ClientB/api-key value="sample-api-key-54321"
vault kv put secret/ClientB/private-key value="sample-private-key-09876"

echo "Vault setup completed successfully!"
echo "Root token: $ROOT_TOKEN"
echo "Unseal keys: Check /vault/init.json"
echo "Signing service credentials: Check /vault/signing-service-credentials.json"
