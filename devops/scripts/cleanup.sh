#!/bin/bash

# Cleanup script for Hummingbot Infrastructure
set -e

echo "🧹 Cleaning up Hummingbot Infrastructure..."

cd docker-compose

# Stop and remove all services
echo "🐳 Stopping and removing Docker Compose services..."
docker-compose down -v

# Remove Docker images
echo "🗑️ Removing Docker images..."
docker-compose images -q | xargs -r docker rmi -f

# Remove volumes
echo "🗑️ Removing Docker volumes..."
docker volume ls -q | grep hummingbot | xargs -r docker volume rm

# Remove networks
echo "🗑️ Removing Docker networks..."
docker network ls -q | grep hummingbot | xargs -r docker network rm

# Clean up local files
echo "🗑️ Cleaning up local files..."
rm -rf ../data/*
rm -rf ../logs/*
rm -f vault.crt vault.key
rm -f .env

echo "✅ Cleanup completed successfully!"
echo ""
echo "💡 All data and containers have been removed."
echo "💡 To deploy again, run: ./scripts/deploy.sh"
