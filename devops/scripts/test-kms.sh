#!/bin/bash

# Test AWS KMS Integration for Vault Auto-Unseal
set -e

echo "Testing AWS KMS integration for Vault auto-unseal..."

# Check if AWS CLI is installed
if ! command -v aws &> /dev/null; then
    echo "Error: AWS CLI is not installed. Please install it first."
    exit 1
fi

# Check if AWS credentials are configured
if ! aws sts get-caller-identity &> /dev/null; then
    echo "Error: AWS credentials not configured. Please run 'aws configure' first."
    exit 1
fi

# Set variables
REGION="us-east-1"
KEY_ALIAS="vault-unseal-key"

echo "Testing KMS key access..."

# Test if the KMS key exists and is accessible
KEY_ID=$(aws kms describe-key \
    --key-id "alias/$KEY_ALIAS" \
    --region $REGION \
    --query 'KeyMetadata.KeyId' \
    --output text 2>/dev/null)

if [ $? -eq 0 ]; then
    echo "✅ KMS key found: $KEY_ID"
else
    echo "❌ KMS key not found. Please run setup-kms.sh first."
    exit 1
fi

# Test encryption/decryption
echo "Testing encryption/decryption..."

# Create a test message
TEST_MESSAGE="Vault auto-unseal test message"
echo "Test message: $TEST_MESSAGE"

# Encrypt the message
ENCRYPT_RESPONSE=$(aws kms encrypt \
    --key-id "alias/$KEY_ALIAS" \
    --plaintext "$TEST_MESSAGE" \
    --region $REGION \
    --output text \
    --query CiphertextBlob)

if [ $? -eq 0 ]; then
    echo "✅ Encryption successful"
else
    echo "❌ Encryption failed"
    exit 1
fi

# Decrypt the message
DECRYPT_RESPONSE=$(aws kms decrypt \
    --ciphertext-blob "$ENCRYPT_RESPONSE" \
    --region $REGION \
    --output text \
    --query Plaintext | base64 -d)

if [ $? -eq 0 ]; then
    echo "✅ Decryption successful"
    echo "Decrypted message: $DECRYPT_RESPONSE"
    
    if [ "$DECRYPT_RESPONSE" = "$TEST_MESSAGE" ]; then
        echo "✅ Message integrity verified"
    else
        echo "❌ Message integrity check failed"
        exit 1
    fi
else
    echo "❌ Decryption failed"
    exit 1
fi

# Test Vault status
echo "Testing Vault status..."
if command -v vault &> /dev/null; then
    VAULT_STATUS=$(vault status 2>/dev/null || echo "Vault not accessible")
    echo "Vault status: $VAULT_STATUS"
else
    echo "Vault CLI not available for status check"
fi

echo ""
echo "✅ AWS KMS integration test completed successfully!"
echo ""
echo "Your KMS key is properly configured and accessible."
echo "Vault should now be able to use auto-unseal with this key."
