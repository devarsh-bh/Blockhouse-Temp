#!/bin/bash

# Restore script for Hummingbot Infrastructure
set -e

if [ -z "$1" ]; then
    echo "❌ Please provide backup directory path"
    echo "Usage: $0 <backup_directory>"
    exit 1
fi

BACKUP_DIR="$1"

if [ ! -d "$BACKUP_DIR" ]; then
    echo "❌ Backup directory does not exist: $BACKUP_DIR"
    exit 1
fi

echo "🔄 Restoring from backup: $BACKUP_DIR"

# Check if backup manifest exists
if [ ! -f "$BACKUP_DIR/backup-manifest.json" ]; then
    echo "❌ Backup manifest not found. Invalid backup directory."
    exit 1
fi

# Stop services first
echo "🛑 Stopping services..."
cd docker-compose
docker-compose down

# Start services
echo "🐳 Starting services..."
docker-compose up -d

# Wait for services to be ready
echo "⏳ Waiting for services to be ready..."
sleep 30

# Restore Vault data
echo "🔐 Restoring Vault data..."
if [ -f "$BACKUP_DIR/vault-backup.snap" ]; then
    docker cp "$BACKUP_DIR/vault-backup.snap" $(docker-compose ps -q vault):/tmp/vault-backup.snap
    docker-compose exec vault vault operator raft snapshot restore /tmp/vault-backup.snap
    echo "✅ Vault data restored"
else
    echo "⚠️ Vault backup not found, skipping..."
fi

# Restore Vault credentials
echo "📋 Restoring Vault credentials..."
if [ -f "$BACKUP_DIR/vault-credentials.env" ]; then
    cp "$BACKUP_DIR/vault-credentials.env" .env
    echo "✅ Vault credentials restored"
else
    echo "⚠️ Vault credentials not found, skipping..."
fi

# Restore Consul data
echo "🗄️ Restoring Consul data..."
if [ -d "$BACKUP_DIR/consul-data" ]; then
    docker cp "$BACKUP_DIR/consul-data" $(docker-compose ps -q consul):/consul/
    echo "✅ Consul data restored"
else
    echo "⚠️ Consul backup not found, skipping..."
fi

# Restore Prometheus data
echo "📊 Restoring Prometheus data..."
if [ -d "$BACKUP_DIR/prometheus-data" ]; then
    docker cp "$BACKUP_DIR/prometheus-data" $(docker-compose ps -q prometheus):/prometheus/
    echo "✅ Prometheus data restored"
else
    echo "⚠️ Prometheus backup not found, skipping..."
fi

# Restore Grafana data
echo "📈 Restoring Grafana data..."
if [ -d "$BACKUP_DIR/grafana-data" ]; then
    docker cp "$BACKUP_DIR/grafana-data" $(docker-compose ps -q grafana):/var/lib/grafana/
    echo "✅ Grafana data restored"
else
    echo "⚠️ Grafana backup not found, skipping..."
fi

# Restart services to apply changes
echo "🔄 Restarting services..."
docker-compose restart

echo "✅ Restore completed successfully!"
echo ""
echo "💡 Please verify that all services are running correctly:"
echo "   docker-compose ps"
