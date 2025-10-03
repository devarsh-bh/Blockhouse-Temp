#!/bin/bash

# AWS KMS Setup Script for Vault Auto-Unseal
set -e

echo "Setting up AWS KMS for Vault auto-unseal..."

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
REGION="eu-west-2"

# KMS key
KEY_ALIAS="vault-unseal"
KEY_DESCRIPTION="Vault Auto-Unseal Key for Vault Infrastructure"

# Vault role
VAULT_ROLE="vault-staging-access"
VAULT_POLICY="vault-staging-policy"
VAULT_EC2_INSTANCE="vault-staging"


echo "Creating KMS key in region: $REGION"

# Create the KMS key
KEY_ID=$(aws kms create-key \
    --description "$KEY_DESCRIPTION" \
    --key-usage ENCRYPT_DECRYPT \
    --key-spec SYMMETRIC_DEFAULT \
    --region $REGION \
    --query 'KeyMetadata.KeyId' \
    --output text)

echo "Created KMS key with ID: $KEY_ID"

# Create alias for the key
aws kms create-alias \
    --alias-name "alias/$KEY_ALIAS" \
    --target-key-id $KEY_ID \
    --region $REGION

echo "Created alias: alias/$KEY_ALIAS"

# Create IAM Policy Document for accessing the KMS key
cat > vault-kms-access-policy.json <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "Enable KMS Key Access",
            "Effect": "Allow",
            "Action": [
                "kms:Encrypt",
                "kms:Decrypt",
                "kms:ReEncrypt*",
                "kms:GenerateDataKey*",
                "kms:DescribeKey"
            ],
            "Resource": "arn:aws:kms:$REGION:$(aws sts get-caller-identity --query Account --output text):key/$KEY_ID"
        }
    ]
}
EOF

# Create the policy
aws iam create-policy --policy-name $VAULT_ROLE-policy --policy-document file://vault-kms-access-policy.json
echo "Created IAM policy: $VAULT_ROLE-policy"

# Create Assume Role Policy for a specific EC2 instance
cat > vault-assume-role-policy.json <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:ec2:$REGION:$(aws sts get-caller-identity --query Account --output text):instance/$VAULT_EC2_INSTANCE"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}
EOF

# Create the role and attach the policy
aws iam create-role --role-name $VAULT_ROLE --assume-role-policy-document file://vault-assume-role-policy.json
aws iam attach-role-policy --role-name $VAULT_ROLE --policy-arn arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):policy/$VAULT_ROLE-policy
echo "Created IAM role: $VAULT_ROLE"

# Policy document for KMS key to allow the role to access
cat > vault-kms-key-policy.json <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):role/$VAULT_ROLE"
            },
            "Action": [
                "kms:Encrypt",
                "kms:Decrypt",
                "kms:ReEncrypt*",
                "kms:GenerateDataKey*",
                "kms:DescribeKey"
            ],
            "Resource": "*"
        }
    ]
}
EOF

# Update the KMS key policy to allow the role to access the KMS key
aws kms put-key-policy --key-id $KEY_ID --policy-name default --policy file://vault-kms-key-policy.json
echo "Updated KMS key policy to allow the role to access the KMS key"

# Clean up temporary files
rm -f vault-kms-access-policy.json vault-assume-role-policy.json vault-kms-key-policy.json

echo ""
echo "✅ AWS KMS setup completed successfully!"
echo ""
echo "Next steps:"
echo "1. Update your Vault configuration with the correct region and key ID"
echo "2. Set AWS credentials in your Vault environment"
echo "3. Restart Vault to use auto-unseal"
echo ""
echo "Key Information:"
echo "- KMS Key ID: $KEY_ID"
echo "- Key Alias: alias/$KEY_ALIAS"
echo "- Region: $REGION"
echo "- IAM Role: $VAULT_ROLE"
