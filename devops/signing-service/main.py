"""
Secure Signing Service API
A microservice that acts as a bridge between Hummingbot containers and Vault
"""

import os
import json
import logging
import time
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from contextlib import asynccontextmanager

import httpx
import structlog
from fastapi import FastAPI, HTTPException, Depends, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response

# Configure structured logging
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        structlog.processors.JSONRenderer()
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger()

# Prometheus metrics
REQUEST_COUNT = Counter('signing_service_requests_total', 'Total requests', ['method', 'endpoint', 'status'])
REQUEST_DURATION = Histogram('signing_service_request_duration_seconds', 'Request duration', ['method', 'endpoint'])
VAULT_OPERATIONS = Counter('vault_operations_total', 'Vault operations', ['operation', 'client_id', 'status'])

# Configuration
class Settings:
    vault_url: str = os.getenv("VAULT_URL", "https://vault:8200")
    vault_token: str = os.getenv("VAULT_TOKEN", "")
    role_id: str = os.getenv("VAULT_ROLE_ID", "")
    secret_id: str = os.getenv("VAULT_SECRET_ID", "")
    jwt_secret: str = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 60
    enable_mtls: bool = os.getenv("ENABLE_MTLS", "true").lower() == "true"
    trusted_hosts: list = os.getenv("TRUSTED_HOSTS", "localhost,127.0.0.1,signing-service").split(",")
    
    # Client ACLs
    client_acls: Dict[str, list] = {
        "ClientA": ["secret/data/ClientA/*"],
        "ClientB": ["secret/data/ClientB/*"],
        "hummingbot-dev": ["secret/data/*"]  # Dev environment has broader access
    }

settings = Settings()

# Pydantic models
class SecretRequest(BaseModel):
    secret_path: str = Field(..., description="Path to the secret in Vault")
    client_id: str = Field(..., description="Client identifier")
    wrap_ttl: Optional[str] = Field("5m", description="Response wrapping TTL")

class SecretResponse(BaseModel):
    wrapped_token: str = Field(..., description="Response-wrapped token containing the secret")
    ttl: int = Field(..., description="Time to live in seconds")
    creation_time: str = Field(..., description="Token creation timestamp")

class HealthResponse(BaseModel):
    status: str
    vault_connected: bool
    timestamp: str

# Vault client
class VaultClient:
    def __init__(self):
        self.base_url = settings.vault_url
        self.token = None
        self.client = httpx.AsyncClient(verify=False)  # In production, use proper certificates
    
    async def authenticate(self):
        """Authenticate with Vault using AppRole"""
        try:
            auth_data = {
                "role_id": settings.role_id,
                "secret_id": settings.secret_id
            }
            
            response = await self.client.post(
                f"{self.base_url}/v1/auth/approle/login",
                json=auth_data
            )
            response.raise_for_status()
            
            result = response.json()
            self.token = result["auth"]["client_token"]
            
            logger.info("Successfully authenticated with Vault")
            return True
            
        except Exception as e:
            logger.error("Failed to authenticate with Vault", error=str(e))
            return False
    
    async def get_secret(self, path: str) -> Dict[str, Any]:
        """Retrieve secret from Vault"""
        if not self.token:
            await self.authenticate()
        
        headers = {"X-Vault-Token": self.token}
        
        try:
            response = await self.client.get(
                f"{self.base_url}/v1/{path}",
                headers=headers
            )
            response.raise_for_status()
            
            result = response.json()
            return result["data"]["data"]  # Extract the actual secret data
            
        except Exception as e:
            logger.error("Failed to retrieve secret", path=path, error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to retrieve secret: {str(e)}"
            )
    
    async def wrap_secret(self, secret_data: Dict[str, Any], ttl: str = "5m") -> str:
        """Wrap secret in a response-wrapped token"""
        if not self.token:
            await self.authenticate()
        
        headers = {
            "X-Vault-Token": self.token,
            "X-Vault-Wrap-TTL": ttl
        }
        
        try:
            # Use a dummy endpoint to create a wrapped token
            response = await self.client.post(
                f"{self.base_url}/v1/sys/wrapping/wrap",
                headers=headers,
                json=secret_data
            )
            response.raise_for_status()
            
            result = response.json()
            return result["wrap_info"]["token"]
            
        except Exception as e:
            logger.error("Failed to wrap secret", error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to wrap secret: {str(e)}"
            )

vault_client = VaultClient()

# Authentication and authorization
security = HTTPBearer()

def verify_jwt_token(credentials: HTTPAuthorizationCredentials = Security(security)) -> Dict[str, Any]:
    """Verify JWT token and extract claims"""
    try:
        from jose import jwt
        
        token = credentials.credentials
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm]
        )
        
        # Check token expiration
        if payload.get("exp", 0) < time.time():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has expired"
            )
        
        return payload
        
    except Exception as e:
        logger.error("JWT verification failed", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

def verify_client_access(client_id: str, secret_path: str) -> bool:
    """Verify client has access to the requested secret path"""
    allowed_paths = settings.client_acls.get(client_id, [])
    
    for allowed_path in allowed_paths:
        if secret_path.startswith(allowed_path.replace("*", "")):
            return True
    
    return False

# FastAPI app
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events"""
    # Startup
    logger.info("Starting Signing Service")
    await vault_client.authenticate()
    yield
    # Shutdown
    logger.info("Shutting down Signing Service")
    await vault_client.client.aclose()

app = FastAPI(
    title="Secure Signing Service",
    description="A microservice that acts as a bridge between Hummingbot containers and Vault",
    version="1.0.0",
    lifespan=lifespan
)

# Middleware
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.trusted_hosts
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routes
@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    vault_connected = await vault_client.authenticate()
    
    return HealthResponse(
        status="healthy" if vault_connected else "unhealthy",
        vault_connected=vault_connected,
        timestamp=datetime.utcnow().isoformat()
    )

@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint"""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/secrets", response_model=SecretResponse)
async def get_secret(
    request: SecretRequest,
    claims: Dict[str, Any] = Depends(verify_jwt_token)
):
    """Retrieve a secret from Vault and return it wrapped"""
    start_time = time.time()
    
    try:
        # Verify client access
        if not verify_client_access(request.client_id, request.secret_path):
            logger.warning(
                "Access denied",
                client_id=request.client_id,
                secret_path=request.secret_path
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this secret"
            )
        
        # Get secret from Vault
        secret_data = await vault_client.get_secret(request.secret_path)
        
        # Wrap the secret
        wrapped_token = await vault_client.wrap_secret(secret_data, request.wrap_ttl)
        
        # Log the operation (without secret values)
        logger.info(
            "Secret retrieved and wrapped",
            client_id=request.client_id,
            secret_path=request.secret_path,
            timestamp=datetime.utcnow().isoformat()
        )
        
        # Update metrics
        REQUEST_COUNT.labels(method="POST", endpoint="/secrets", status="200").inc()
        VAULT_OPERATIONS.labels(operation="get_secret", client_id=request.client_id, status="success").inc()
        
        return SecretResponse(
            wrapped_token=wrapped_token,
            ttl=300,  # 5 minutes default
            creation_time=datetime.utcnow().isoformat()
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/secrets", status="500").inc()
        VAULT_OPERATIONS.labels(operation="get_secret", client_id=request.client_id, status="error").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/secrets").observe(time.time() - start_time)

@app.post("/unwrap")
async def unwrap_token(
    wrapped_token: str,
    claims: Dict[str, Any] = Depends(verify_jwt_token)
):
    """Unwrap a response-wrapped token to get the actual secret"""
    start_time = time.time()
    
    try:
        if not vault_client.token:
            await vault_client.authenticate()
        
        headers = {"X-Vault-Token": vault_client.token}
        
        response = await vault_client.client.post(
            f"{vault_client.base_url}/v1/sys/wrapping/unwrap",
            headers=headers,
            json={"token": wrapped_token}
        )
        response.raise_for_status()
        
        result = response.json()
        secret_data = result["data"]
        
        logger.info(
            "Token unwrapped successfully",
            client_id=claims.get("client_id"),
            timestamp=datetime.utcnow().isoformat()
        )
        
        REQUEST_COUNT.labels(method="POST", endpoint="/unwrap", status="200").inc()
        
        return {"secret": secret_data}
        
    except Exception as e:
        logger.error("Failed to unwrap token", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/unwrap", status="500").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to unwrap token"
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/unwrap").observe(time.time() - start_time)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_config={
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "default": {
                    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                },
            },
            "handlers": {
                "default": {
                    "formatter": "default",
                    "class": "logging.StreamHandler",
                    "stream": "ext://sys.stdout",
                },
            },
            "root": {
                "level": "INFO",
                "handlers": ["default"],
            },
        }
    )
