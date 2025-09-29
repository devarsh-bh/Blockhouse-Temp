# Hummingbot Infrastructure

A secure, robust, and fault-tolerant infrastructure system for Hummingbot trading bots, featuring HashiCorp Vault for secret management, a secure signing service API, and comprehensive monitoring.

## 🏗️ Architecture

This infrastructure consists of three main services:

### 1. HashiCorp Vault Service
- **Purpose**: Secure storage and management of private keys and secrets
- **Features**:
  - Client-specific secret isolation (`secret/data/ClientA/keyname`)
  - KMS auto-unseal for high availability
  - Automatic key rotation without re-encryption
  - Audit logging for all operations
  - Root key rotation and recovery key support
  - Response-wrapped tokens for secure secret delivery

### 2. Signing Service API
- **Purpose**: Secure microservice acting as a bridge between Hummingbot containers and Vault
- **Features**:
  - Multiple authentication methods (mTLS, JWT, Kubernetes service accounts)
  - Fine-grained ACLs per client
  - Response-wrapped tokens for one-time secret access
  - Comprehensive audit logging
  - Prometheus metrics integration

### 3. Monitoring Stack
- **ELK Stack**: Elasticsearch, Logstash, Kibana for log aggregation and analysis
- **Prometheus & Grafana**: Metrics collection and visualization
- **Filebeat**: Log collection and forwarding

## 🚀 Quick Start

### Prerequisites
- Docker and Docker Compose installed
- OpenSSL for certificate generation
- At least 4GB RAM available
- Ports 8000, 8200, 3000, 5601, 9090, 8500 available

### Deployment

1. **Clone and navigate to the project**:
   ```bash
   git clone <repository-url>
   cd hummingbot-infra
   ```

2. **Deploy the infrastructure**:
   ```bash
   ./scripts/deploy.sh
   ```

3. **Access the services**:
   - Vault UI: https://localhost:8200
   - Signing Service: http://localhost:8000
   - Kibana: http://localhost:5601
   - Grafana: http://localhost:3000 (admin/admin)
   - Prometheus: http://localhost:9090

### Management Commands

```bash
# Stop all services
./scripts/stop.sh

# Clean up everything (removes all data)
./scripts/cleanup.sh

# Create backup
./scripts/backup.sh

# Restore from backup
./scripts/restore.sh <backup_directory>
```

## 🔐 Security Features

### Vault Security
- **TLS Encryption**: All communications encrypted with TLS 1.2+
- **KMS Auto-unseal**: Automatic unsealing using AWS KMS (configurable)
- **Audit Logging**: Complete audit trail of all operations
- **Key Rotation**: Automatic key rotation without downtime
- **Access Policies**: Fine-grained access control per client

### Signing Service Security
- **mTLS Authentication**: Mutual TLS for production environments
- **JWT Tokens**: Short-lived tokens for development
- **Response Wrapping**: Secrets wrapped in one-time tokens
- **ACL Enforcement**: Per-client access control
- **Audit Logging**: All operations logged without exposing secrets

### Network Security
- **Isolated Network**: All services run in isolated Docker network
- **Trusted Hosts**: Configurable trusted host validation
- **CORS Protection**: Proper CORS configuration
- **Health Checks**: Comprehensive health monitoring

## 📊 Monitoring and Observability

### Logging
- **Structured Logging**: JSON-formatted logs for easy parsing
- **Centralized Collection**: All logs collected in Elasticsearch
- **Real-time Analysis**: Kibana dashboards for log analysis
- **Audit Trail**: Complete audit trail for compliance

### Metrics
- **Prometheus Metrics**: Custom metrics for all services
- **Grafana Dashboards**: Pre-configured dashboards for monitoring
- **Health Checks**: Automated health monitoring
- **Alerting**: Configurable alerts for critical events

### Key Metrics Tracked
- Request rates and response times
- Vault operations and errors
- Secret access patterns
- Authentication failures
- System resource usage

## 🔧 Configuration

### Environment Variables

Create a `.env` file in the `docker-compose` directory:

```env
# Vault Configuration
VAULT_TOKEN=your-vault-token
VAULT_ROLE_ID=your-role-id
VAULT_SECRET_ID=your-secret-id

# JWT Configuration
JWT_SECRET=your-jwt-secret-key

# Security
ENABLE_MTLS=true
TRUSTED_HOSTS=localhost,127.0.0.1,signing-service

# Monitoring
PROMETHEUS_RETENTION=200h
GRAFANA_ADMIN_PASSWORD=admin
```

### Client Configuration

#### Adding New Clients

1. **Create Vault Policy**:
   ```bash
   vault policy write clientc-policy - <<EOF
   path "secret/data/ClientC/*" {
     capabilities = ["create", "read", "update", "delete", "list"]
   }
   EOF
   ```

2. **Update Signing Service ACLs**:
   ```python
   client_acls: Dict[str, list] = {
       "ClientA": ["secret/data/ClientA/*"],
       "ClientB": ["secret/data/ClientB/*"],
       "ClientC": ["secret/data/ClientC/*"],  # Add new client
   }
   ```

3. **Create JWT Role** (if using JWT auth):
   ```bash
   vault write auth/jwt/role/clientc \
     role_type="jwt" \
     bound_audiences="hummingbot" \
     user_claim="sub" \
     bound_claims_type="glob" \
     bound_claims="client_id=ClientC" \
     token_policies="clientc-policy" \
     token_ttl=1h
   ```

## 🔄 API Usage

### Signing Service API

#### Get Secret (with response wrapping)
```bash
curl -X POST "http://localhost:8000/secrets" \
  -H "Authorization: Bearer <jwt-token>" \
  -H "Content-Type: application/json" \
  -d '{
    "secret_path": "secret/data/ClientA/api-key",
    "client_id": "ClientA",
    "wrap_ttl": "5m"
  }'
```

#### Unwrap Token
```bash
curl -X POST "http://localhost:8000/unwrap" \
  -H "Authorization: Bearer <jwt-token>" \
  -H "Content-Type: application/json" \
  -d '{"wrapped_token": "<wrapped-token>"}'
```

#### Health Check
```bash
curl "http://localhost:8000/health"
```

#### Metrics
```bash
curl "http://localhost:8000/metrics"
```

### Vault API

#### Store Secret
```bash
curl -X POST "https://localhost:8200/v1/secret/data/ClientA/new-key" \
  -H "X-Vault-Token: <vault-token>" \
  -H "Content-Type: application/json" \
  -d '{"data": {"value": "secret-value"}}'
```

#### Retrieve Secret
```bash
curl -X GET "https://localhost:8200/v1/secret/data/ClientA/api-key" \
  -H "X-Vault-Token: <vault-token>"
```

## 🛠️ Development

### Local Development

1. **Start services in development mode**:
   ```bash
   cd docker-compose
   docker-compose up -d
   ```

2. **View logs**:
   ```bash
   docker-compose logs -f signing-service
   docker-compose logs -f vault
   ```

3. **Access service shells**:
   ```bash
   docker-compose exec signing-service bash
   docker-compose exec vault sh
   ```

### Testing

```bash
# Run signing service tests
cd signing-service
python -m pytest tests/

# Test Vault connectivity
curl -k https://localhost:8200/v1/sys/health

# Test signing service
curl http://localhost:8000/health
```

## 🔒 Production Considerations

### Security Hardening
1. **Change default passwords and tokens**
2. **Use proper SSL certificates**
3. **Enable mTLS for all communications**
4. **Configure proper firewall rules**
5. **Regular security updates**

### High Availability
1. **Use external Consul cluster**
2. **Configure Vault HA mode**
3. **Set up load balancers**
4. **Implement proper backup procedures**

### Monitoring
1. **Set up alerting rules**
2. **Configure log retention policies**
3. **Monitor resource usage**
4. **Regular health checks**

## 📚 Documentation

- [Vault Documentation](https://www.vaultproject.io/docs)
- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [Prometheus Documentation](https://prometheus.io/docs/)
- [Grafana Documentation](https://grafana.com/docs/)

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For support and questions:
- Create an issue in the repository
- Check the documentation
- Review the logs for troubleshooting

## 🔄 Changelog

### v1.0.0
- Initial release
- HashiCorp Vault integration
- Secure signing service API
- Comprehensive monitoring stack
- Docker Compose deployment
- Backup and restore functionality
