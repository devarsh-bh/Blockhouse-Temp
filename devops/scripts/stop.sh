#!/bin/bash

# Stop script for Hummingbot Infrastructure
set -e

echo "🛑 Stopping Hummingbot Infrastructure..."

cd docker-compose

# Stop all services
echo "🐳 Stopping Docker Compose services..."
docker-compose down

echo "✅ All services stopped successfully!"
echo ""
echo "💡 To start services again, run: ./scripts/deploy.sh"
echo "💡 To remove all data, run: ./scripts/cleanup.sh"
