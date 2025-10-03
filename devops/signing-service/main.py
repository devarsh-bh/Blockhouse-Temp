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
import jwt
import structlog
from fastapi import FastAPI, HTTPException, Depends, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from metrics import REQUEST_COUNT, REQUEST_DURATION, VAULT_OPERATIONS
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
        structlog.processors.JSONRenderer(),
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger()


# Configuration
class Settings:
    # Vault
    vault_url: str = os.getenv("VAULT_URL", "https://vault:8200")
    role_id: str = os.getenv("VAULT_ROLE_ID", "")
    secret_id: str = os.getenv("VAULT_SECRET_ID", "")

    # JWT
    jwt_secret: str = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 60

    # Security
    enable_mtls: bool = os.getenv("ENABLE_MTLS", "true").lower() == "true"
    trusted_hosts: list = os.getenv(
        "TRUSTED_HOSTS", "localhost,127.0.0.1,signing-service"
    ).split(",")


settings = Settings()


# Pydantic models
class AuthRequest(BaseModel):
    client_id: str = Field(..., description="Client ID")
    client_secret: str = Field(..., description="Client secret")

class SecretRequest(BaseModel):
    secret_path: str = Field(..., description="Path to the secret in Vault")
    client_id: str = Field(..., description="Client identifier")
    wrap_ttl: Optional[str] = Field("5m", description="Response wrapping TTL")

class SetSecretRequest(BaseModel):
    secret_path: str = Field(..., description="Path to the secret in Vault")
    client_id: str = Field(..., description="Client identifier")
    secret_data: Dict[str, Any] = Field(..., description="Secret data")
    ttl: Optional[str] = Field("5m", description="Response wrapping TTL")

class SetSecretResponse(BaseModel):
    status: str
    timestamp: str

class SecretResponse(BaseModel):
    wrapped_token: str = Field(
        ..., description="Response-wrapped token containing the secret"
    )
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
        # In production, use proper certificates
        self.client = httpx.AsyncClient(verify=False)

    async def authenticate(self):
        """Authenticate with Vault using AppRole"""
        try:
            auth_data = {"role_id": settings.role_id, "secret_id": settings.secret_id}

            response = await self.client.post(
                f"{self.base_url}/v1/auth/approle/login", json=auth_data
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
                f"{self.base_url}/v1/{path}", headers=headers
            )
            response.raise_for_status()

            result = response.json()
            return result["data"]["data"]  # Extract the actual secret data

        except Exception as e:
            logger.error("Failed to retrieve secret", path=path, error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to retrieve secret: {str(e)}",
            )

    async def set_secret(self, path: str, secret_data: Dict[str, Any], ttl: str = "5m"):
        """Set a secret in Vault"""
        if not self.token:
            await self.authenticate()

        headers = {"X-Vault-Token": self.token, "X-Vault-Wrap-TTL": ttl}
        
        try:
            response = await self.client.post(
                f"{self.base_url}/v1/{path}", headers=headers, json=secret_data
            )
            response.raise_for_status()
            
            result = response.json()
            return result["data"]["data"]
        
        except Exception as e:
            logger.error("Failed to set secret", path=path, error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to set secret: {str(e)}",
            )

    async def wrap_secret(self, secret_data: Dict[str, Any], ttl: str = "5m") -> str:
        """Wrap secret in a response-wrapped token"""
        if not self.token:
            await self.authenticate()

        headers = {"X-Vault-Token": self.token, "X-Vault-Wrap-TTL": ttl}

        try:
            # Use a dummy endpoint to create a wrapped token
            response = await self.client.post(
                f"{self.base_url}/v1/sys/wrapping/wrap",
                headers=headers,
                json=secret_data,
            )
            response.raise_for_status()

            result = response.json()
            return result["wrap_info"]["token"]

        except Exception as e:
            logger.error("Failed to wrap secret", error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to wrap secret: {str(e)}",
            )

    async def unwrap_secret(self, wrapped_token: str) -> Dict[str, Any]:
        """Unwrap a response-wrapped token to get the actual secret"""
        if not self.token:
            await self.authenticate()

        headers = {"X-Vault-Token": self.token}

        try:
            response = await self.client.post(
                f"{self.base_url}/v1/sys/wrapping/unwrap",
                headers=headers,
                json={"token": wrapped_token},
            )
            response.raise_for_status()

            result = response.json()
            return result["data"]

        except Exception as e:
            logger.error("Failed to unwrap secret", error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to unwrap secret: {str(e)}",
            )


vault_client = VaultClient()

# Authentication and authorization
security = HTTPBearer()


def verify_jwt_token(
    credentials: HTTPAuthorizationCredentials = Security(security),
) -> Dict[str, Any]:
    """Verify JWT token and extract claims"""
    try:
        token = credentials.credentials
        payload = jwt.decode(
            token, settings.jwt_secret, algorithms=[settings.jwt_algorithm]
        )

        # Check token expiration
        if payload.get("exp", 0) < time.time():
            logger.warning("Token has expired", token=token)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired"
            )

        return payload

    except Exception as e:
        logger.error("JWT verification failed", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        )


def verify_client_access(client_id: str, secret_path: str) -> bool:
    """Verify client has access to the requested secret path"""
    try:
        path_parts = secret_path.split("/")
        if len(path_parts) <= 3:
            return False

        expected_prefix = f"secret/data/{client_id}/"
        if not secret_path.startswith(expected_prefix):
            logger.warning(
                "Access denied - Path doesn't match expected prefix",
                client_id=client_id,
                secret_path=secret_path,
                expected_prefix=expected_prefix,
            )
            return False

        return True

    except Exception as e:
        logger.error("Failed to verify client access", error=str(e))
        return False


async def validate_client_credentials(client_id: str, client_secret: str) -> bool:
    """Validate client credentials against Vault or database"""
    try:
        client_secret_path = f"secret/data/clients/{client_id}"
        stored_secret = await vault_client.get_secret(client_secret_path)
        return stored_secret.get("client_secret") == client_secret

    except Exception as e:
        logger.error("Failed to validate client credentials", error=str(e))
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
    lifespan=lifespan,
)

# Middleware
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)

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
        timestamp=datetime.utcnow().isoformat(),
    )


@app.post("/auth")
async def auth(
    request: AuthRequest,
):
    """Auth endpoint to get a JWT token"""
    try:
        if not await validate_client_credentials(request.client_id, request.client_secret):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid client ID or secret",
            )

        # Create a JWT token
        now = datetime.utcnow()
        payload = {
            "sub": request.client_id,
            "iat": now,
            "exp": now + timedelta(minutes=settings.jwt_expiration_minutes),
            "iss": "Signing Service",
            "aud": "hummingbot",
            "client_id": request.client_id,
            "jti": f"{request.client_id}-{int(now.timestamp())}",
        }
        token = jwt.encode(
            payload, settings.jwt_secret, algorithm=settings.jwt_algorithm
        )
        logger.info(
            "JWT token created successfully",
            client_id=request.client_id,
            expires_at=payload["exp"].isoformat(),
        )

        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": settings.jwt_expiration_minutes * 60,
            "expires_at": payload["exp"].isoformat(),
        }

    except Exception as e:
        logger.error("Failed to create JWT token", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create JWT token",
        )


@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint"""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/secrets", response_model=SecretResponse)
async def get_secret(
    request: SecretRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)
):
    """Retrieve a secret from Vault and return it wrapped"""
    start_time = time.time()

    try:
        # Verify client access
        if not verify_client_access(request.client_id, request.secret_path):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this secret",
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
            timestamp=datetime.utcnow().isoformat(),
        )

        # Update metrics
        REQUEST_COUNT.labels(method="POST", endpoint="/secrets", status="200").inc()
        VAULT_OPERATIONS.labels(
            operation="get_secret", client_id=request.client_id, status="success"
        ).inc()

        return SecretResponse(
            wrapped_token=wrapped_token,
            ttl=300,  # 5 minutes default
            creation_time=datetime.utcnow().isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/secrets", status="500").inc()
        VAULT_OPERATIONS.labels(
            operation="get_secret", client_id=request.client_id, status="error"
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/secrets").observe(
            time.time() - start_time
        )

@app.post("/set-secret")
async def set_secret(
    request: SetSecretRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)
):
    """Set a secret in Vault"""
    start_time = time.time()
    
    try:
        # Verify client access
        if not verify_client_access(request.client_id, request.secret_path):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this secret",
            )

        # Set secret in Vault
        await vault_client.set_secret(request.secret_path, request.secret_data, request.ttl)

        logger.info(
            "Secret set successfully",
            client_id=request.client_id,
            secret_path=request.secret_path,
            timestamp=datetime.utcnow().isoformat(),
        )

        REQUEST_COUNT.labels(method="POST", endpoint="/set-secret", status="200").inc()
        VAULT_OPERATIONS.labels(
            operation="set_secret", client_id=request.client_id, status="success"
        ).inc()

        return SetSecretResponse(
            status="success",
            timestamp=datetime.utcnow().isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/set-secret", status="500").inc()
        VAULT_OPERATIONS.labels(
            operation="set_secret", client_id=request.client_id, status="error"
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/set-secret").observe(
            time.time() - start_time
        )


@app.post("/unwrap")
async def unwrap_token(
    wrapped_token: str, claims: Dict[str, Any] = Depends(verify_jwt_token)
):
    """Unwrap a response-wrapped token to get the actual secret"""
    start_time = time.time()

    try:
        secret_data = await vault_client.unwrap_secret(wrapped_token)

        logger.info(
            "Token unwrapped successfully",
            client_id=claims.get("client_id"),
            timestamp=datetime.utcnow().isoformat(),
        )

        REQUEST_COUNT.labels(method="POST", endpoint="/unwrap", status="200").inc()

        return {"secret": secret_data}

    except Exception as e:
        logger.error("Failed to unwrap token", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/unwrap", status="500").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to unwrap token",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/unwrap").observe(
            time.time() - start_time
        )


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
        },
    )
