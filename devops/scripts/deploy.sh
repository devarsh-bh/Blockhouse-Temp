#!/bin/bash

# Deployment script for Hummingbot Infrastructure
set -e

echo "🚀 Deploying Hummingbot Infrastructure..."

# Check if Docker and Docker Compose are installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker first."
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo "❌ Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

# Create necessary directories
echo "📁 Creating directories..."
mkdir -p data/vault data/consul data/elasticsearch data/prometheus data/grafana
mkdir -p logs/vault logs/signing-service

# Generate SSL certificates for Vault
echo "🔐 Generating SSL certificates..."
if [ ! -f docker-compose/vault.crt ] || [ ! -f docker-compose/vault.key ]; then
    openssl req -x509 -newkey rsa:4096 -keyout docker-compose/vault.key -out docker-compose/vault.crt -days 365 -nodes -subj "/C=US/ST=State/L=City/O=Organization/CN=vault"
    echo "✅ SSL certificates generated"
else
    echo "✅ SSL certificates already exist"
fi

# Copy certificates to vault service
cp docker-compose/vault.crt vault-service/
cp docker-compose/vault.key vault-service/

# Create environment file
echo "📝 Creating environment file..."
if [ ! -f docker-compose/.env ]; then
    cat > docker-compose/.env <<EOF
# Vault Configuration
VAULT_TOKEN=
VAULT_ROLE_ID=
VAULT_SECRET_ID=

# JWT Configuration
JWT_SECRET=$(openssl rand -base64 32)

# Security
ENABLE_MTLS=true
TRUSTED_HOSTS=localhost,127.0.0.1,signing-service

# Monitoring
PROMETHEUS_RETENTION=200h
GRAFANA_ADMIN_PASSWORD=admin
EOF
    echo "✅ Environment file created"
else
    echo "✅ Environment file already exists"
fi

# Start services
echo "🐳 Starting services with Docker Compose..."
cd docker-compose
docker-compose up -d

# Wait for services to be ready
echo "⏳ Waiting for services to be ready..."
sleep 30

# Initialize Vault
echo "🔧 Initializing Vault..."
docker-compose exec vault /vault/scripts/vault-init.sh

# Get Vault credentials
echo "📋 Retrieving Vault credentials..."
VAULT_TOKEN=$(docker-compose exec vault cat /vault/signing-service-credentials.env | grep VAULT_TOKEN | cut -d'=' -f2)
VAULT_ROLE_ID=$(docker-compose exec vault cat /vault/signing-service-credentials.env | grep VAULT_ROLE_ID | cut -d'=' -f2)
VAULT_SECRET_ID=$(docker-compose exec vault cat /vault/signing-service-credentials.env | grep VAULT_SECRET_ID | cut -d'=' -f2)

# Update environment file
sed -i "s/VAULT_TOKEN=/VAULT_TOKEN=$VAULT_TOKEN/" .env
sed -i "s/VAULT_ROLE_ID=/VAULT_ROLE_ID=$VAULT_ROLE_ID/" .env
sed -i "s/VAULT_SECRET_ID=/VAULT_SECRET_ID=$VAULT_SECRET_ID/" .env

# Restart signing service with credentials
echo "🔄 Restarting signing service with credentials..."
docker-compose restart signing-service

# Wait for all services to be healthy
echo "⏳ Waiting for all services to be healthy..."
sleep 30

# Check service health
echo "🏥 Checking service health..."
services=("consul" "vault" "signing-service" "elasticsearch" "kibana" "prometheus" "grafana")

for service in "${services[@]}"; do
    if docker-compose ps | grep -q "$service.*Up"; then
        echo "✅ $service is running"
    else
        echo "❌ $service is not running"
    fi
done

echo ""
echo "🎉 Deployment completed successfully!"
echo ""
echo "📊 Service URLs:"
echo "  Vault UI: https://localhost:8200"
echo "  Signing Service: http://localhost:8000"
echo "  Kibana: http://localhost:5601"
echo "  Grafana: http://localhost:3000 (admin/admin)"
echo "  Prometheus: http://localhost:9090"
echo ""
echo "🔑 Vault Root Token: $VAULT_TOKEN"
echo "📋 Signing Service Credentials:"
echo "  Role ID: $VAULT_ROLE_ID"
echo "  Secret ID: $VAULT_SECRET_ID"
echo ""
echo "📚 Next steps:"
echo "  1. Access Vault UI and change the root token"
echo "  2. Configure mTLS certificates for production"
echo "  3. Set up proper backup procedures"
echo "  4. Configure monitoring alerts"
