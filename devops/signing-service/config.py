import os

# Configuration
class Settings:
    # Vault
    vault = {
        "vault_url": os.getenv("VAULT_URL", "https://vault:8200"),
        "role_id": os.getenv("VAULT_ROLE_ID", ""),
        "secret_id": os.getenv("VAULT_SECRET_ID", ""),
    }

    # JWT
    jwt_secret: str = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 60

    # Security
    enable_mtls: bool = os.getenv("ENABLE_MTLS", "true").lower() == "true"
    trusted_hosts: list = os.getenv(
        "TRUSTED_HOSTS", 
        "localhost,127.0.0.1,signing-service,69.248.146.22"
    ).split(",")
    signing_key_ip_whitelist = {
        "ip_whitelist": os.getenv("SIGNING_KEY_IP_WHITELIST", "").split(","),
        "endpoints": ["/signing-key/secrets"],
    }
    write_key_ip_whitelist = {
        "ip_whitelist": os.getenv("WRITE_KEY_IP_WHITELIST", "").split(","),
        "endpoints": ["/set-secret"],
    }