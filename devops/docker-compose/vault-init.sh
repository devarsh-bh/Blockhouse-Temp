#!/bin/bash

# Vault initialization script for Docker Compose
set -e

echo "Waiting for Vault to be ready..."
until curl -k -s https://vault:8200/v1/sys/health > /dev/null 2>&1; do
  echo "Waiting for Vault..."
  sleep 5
done

echo "Vault is ready. Initializing..."

# Check if Vault is already initialized
if curl -k -s https://vault:8200/v1/sys/init | grep -q '"initialized":true'; then
  echo "Vault is already initialized"
  exit 0
fi

# Initialize Vault
echo "Initializing Vault..."
INIT_RESPONSE=$(curl -k -s -X PUT https://vault:8200/v1/sys/init \
  -d '{"secret_shares":5,"secret_threshold":3}')

# Extract unseal keys and root token
UNSEAL_KEY_1=$(echo $INIT_RESPONSE | jq -r '.keys[0]')
UNSEAL_KEY_2=$(echo $INIT_RESPONSE | jq -r '.keys[1]')
UNSEAL_KEY_3=$(echo $INIT_RESPONSE | jq -r '.keys[2]')
ROOT_TOKEN=$(echo $INIT_RESPONSE | jq -r '.root_token')

echo "Vault initialized successfully!"
echo "Root token: $ROOT_TOKEN"

# Unseal Vault
echo "Unsealing Vault..."
curl -k -s -X PUT https://vault:8200/v1/sys/unseal \
  -d "{\"key\":\"$UNSEAL_KEY_1\"}"

curl -k -s -X PUT https://vault:8200/v1/sys/unseal \
  -d "{\"key\":\"$UNSEAL_KEY_2\"}"

curl -k -s -X PUT https://vault:8200/v1/sys/unseal \
  -d "{\"key\":\"$UNSEAL_KEY_3\"}"

# Set environment variables for other services
export VAULT_TOKEN=$ROOT_TOKEN

# Enable audit logging
echo "Enabling audit logging..."
curl -k -s -X PUT https://vault:8200/v1/sys/audit/file-audit \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"type":"file","options":{"file_path":"/vault/logs/audit.log"}}'

# Enable KV secrets engine
echo "Enabling KV secrets engine..."
curl -k -s -X POST https://vault:8200/v1/sys/mounts/secret \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"type":"kv","options":{"versioned":true}}'

# Create policies
echo "Creating policies..."

# Policy for ClientA
curl -k -s -X PUT https://vault:8200/v1/sys/policies/acl/clienta-policy \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"policy":"path \"secret/data/ClientA/*\" {\n  capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\"]\n}\n\npath \"secret/metadata/ClientA/*\" {\n  capabilities = [\"list\", \"read\"]\n}"}'

# Policy for ClientB
curl -k -s -X PUT https://vault:8200/v1/sys/policies/acl/clientb-policy \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"policy":"path \"secret/data/ClientB/*\" {\n  capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\"]\n}\n\npath \"secret/metadata/ClientB/*\" {\n  capabilities = [\"list\", \"read\"]\n}"}'

# Policy for signing service
curl -k -s -X PUT https://vault:8200/v1/sys/policies/acl/signing-service-policy \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"policy":"path \"secret/data/*\" {\n  capabilities = [\"read\", \"list\"]\n}\n\npath \"sys/wrapping/wrap\" {\n  capabilities = [\"update\"]\n}\n\npath \"sys/wrapping/unwrap\" {\n  capabilities = [\"update\"]\n}"}'

# Enable AppRole auth method
echo "Enabling AppRole authentication..."
curl -k -s -X POST https://vault:8200/v1/sys/auth/approle \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"type":"approle"}'

# Create AppRole for signing service
echo "Creating AppRole for signing service..."
curl -k -s -X PUT https://vault:8200/v1/auth/approle/role/signing-service \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"token_policies":"signing-service-policy","token_ttl":"1h","token_max_ttl":"4h","secret_id_ttl":"24h"}'

# Get role-id and secret-id for signing service
ROLE_ID=$(curl -k -s -X GET https://vault:8200/v1/auth/approle/role/signing-service/role-id \
  -H "X-Vault-Token: $ROOT_TOKEN" | jq -r '.data.role_id')

SECRET_ID=$(curl -k -s -X POST https://vault:8200/v1/auth/approle/role/signing-service/secret-id \
  -H "X-Vault-Token: $ROOT_TOKEN" | jq -r '.data.secret_id')

echo "Signing service credentials:"
echo "Role ID: $ROLE_ID"
echo "Secret ID: $SECRET_ID"

# Save credentials to environment file
cat > /vault/signing-service-credentials.env <<EOF
VAULT_TOKEN=$ROOT_TOKEN
VAULT_ROLE_ID=$ROLE_ID
VAULT_SECRET_ID=$SECRET_ID
JWT_SECRET=your-jwt-secret-key-change-in-production
EOF

# Create sample secrets
echo "Creating sample secrets..."
curl -k -s -X POST https://vault:8200/v1/secret/data/ClientA/api-key \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"data":{"value":"sample-api-key-12345"}}'

curl -k -s -X POST https://vault:8200/v1/secret/data/ClientA/private-key \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"data":{"value":"sample-private-key-67890"}}'

curl -k -s -X POST https://vault:8200/v1/secret/data/ClientB/api-key \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"data":{"value":"sample-api-key-54321"}}'

curl -k -s -X POST https://vault:8200/v1/secret/data/ClientB/private-key \
  -H "X-Vault-Token: $ROOT_TOKEN" \
  -d '{"data":{"value":"sample-private-key-09876"}}'

echo "Vault setup completed successfully!"
echo "Credentials saved to /vault/signing-service-credentials.env"
