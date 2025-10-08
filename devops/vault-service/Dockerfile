FROM  hashicorp/vault:1.15.2

# Install additional tools for KMS integration
RUN apk add --no-cache curl jq

# Copy configuration files
COPY vault.hcl /vault/config/
COPY scripts/ /vault/scripts/
COPY certs/ /vault/certs/

# Create necessary directories
RUN mkdir -p /vault/data /vault/logs

# Set proper permissions
RUN chown -R vault:vault /vault

# Expose Vault port
EXPOSE 8200

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD vault status || exit 1

# Start Vault
CMD ["vault", "server", "-config=/vault/config/vault.hcl"]
