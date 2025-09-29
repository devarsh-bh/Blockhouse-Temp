#!/bin/bash

# Backup script for Hummingbot Infrastructure
set -e

BACKUP_DIR="./backups/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "💾 Creating backup in $BACKUP_DIR..."

cd docker-compose

# Backup Vault data
echo "🔐 Backing up Vault data..."
docker-compose exec vault vault operator raft snapshot save /tmp/vault-backup.snap
docker cp $(docker-compose ps -q vault):/tmp/vault-backup.snap "$BACKUP_DIR/vault-backup.snap"

# Backup Vault configuration
echo "📋 Backing up Vault configuration..."
docker-compose exec vault cat /vault/signing-service-credentials.env > "$BACKUP_DIR/vault-credentials.env"

# Backup Consul data
echo "🗄️ Backing up Consul data..."
docker cp $(docker-compose ps -q consul):/consul/data "$BACKUP_DIR/consul-data"

# Backup Elasticsearch data
echo "🔍 Backing up Elasticsearch data..."
docker-compose exec elasticsearch curl -X POST "localhost:9200/_snapshot/backup_repo/snapshot_$(date +%Y%m%d_%H%M%S)?wait_for_completion=true"

# Backup Prometheus data
echo "📊 Backing up Prometheus data..."
docker cp $(docker-compose ps -q prometheus):/prometheus "$BACKUP_DIR/prometheus-data"

# Backup Grafana data
echo "📈 Backing up Grafana data..."
docker cp $(docker-compose ps -q grafana):/var/lib/grafana "$BACKUP_DIR/grafana-data"

# Create backup manifest
cat > "$BACKUP_DIR/backup-manifest.json" <<EOF
{
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "version": "1.0",
  "services": [
    "vault",
    "consul", 
    "elasticsearch",
    "prometheus",
    "grafana"
  ],
  "files": [
    "vault-backup.snap",
    "vault-credentials.env",
    "consul-data/",
    "prometheus-data/",
    "grafana-data/"
  ]
}
EOF

echo "✅ Backup completed successfully!"
echo "📁 Backup location: $BACKUP_DIR"
echo ""
echo "💡 To restore from backup, run: ./scripts/restore.sh $BACKUP_DIR"
