"""
Secure Signing Service API
A microservice that acts as a bridge between Hummingbot containers and Vault
"""

import io
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Any
from contextlib import asynccontextmanager

import jwt
import structlog
from fastapi import FastAPI, HTTPException, Depends, Security, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from metrics import REQUEST_COUNT, REQUEST_DURATION, VAULT_OPERATIONS
from starlette.responses import Response, StreamingResponse
from starlette.middleware.base import BaseHTTPMiddleware

from config import Settings
from vault_client import VaultClient
from models import *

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
logger = logger.bind(module="main")

# Create settings and vault client
settings = Settings()
vault_client = VaultClient(settings.vault, logger)

# Authentication and authorization
security = HTTPBearer()


def verify_jwt_token(credentials: HTTPAuthorizationCredentials = Security(security)) -> Dict[str, Any]:
    """Verify JWT token and extract claims"""
    try:
        token = credentials.credentials
        payload = jwt.decode(
            token, settings.jwt_secret, algorithms=[settings.jwt_algorithm], 
            audience="hummingbot"
        )

        # Check token expiration
        if payload.get("exp", 0) < time.time():
            logger.warning("Token has expired", token=token)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired"
            )

        if "sub" not in payload:
            logger.warning("Token is missing sub claim", token=token)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Token is missing sub claim"
            )

        return payload

    except Exception as e:
        logger.error("JWT verification failed", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        )
    
def verify_client_id(client_id: str, payload: Dict[str, Any]) -> bool:
    """Verify client ID matches the payload"""
    if payload.get("sub") != client_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied to this client",
        )
    return True

def verify_client_access(client_id: str, secret_path: str, client_ip: str = None) -> bool:
    """Verify client has access to the requested secret path"""
    try:
        # if client_ip is not provided, return True
        if client_ip is None:
            return True

        path_parts = secret_path.split("/")
        if len(path_parts) < 3:
            return False

        # check if secret path has clientid/accountid/signing-key/keyname then check for ip whitelisting
        if path_parts[2] == "signing-key" and path_parts[0] == client_id:
            return (client_ip in settings.signing_key_ip_whitelist["ip_whitelist"])
        else:
            return True

    except Exception as e:
        logger.error("Failed to verify client access", error=str(e))
        return False

async def validate_client_credentials(client_id: str, client_secret: str) -> bool:
    """Validate client credentials against Vault or database"""
    try:
        client_secret_path = f"clients/{client_id}"
        stored_secret = await vault_client.get_secret(client_secret_path)
        return stored_secret == client_secret

    except Exception as e:
        logger.error("Failed to validate client credentials", error=str(e))
        return False


# FastAPI app
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events"""
    # Startup
    logger.info("Starting Vault Password Access Service")
    await vault_client.authenticate()
    yield
    # Shutdown
    logger.info("Shutting down Vault Password Access Service")
    await vault_client.client.aclose()


app = FastAPI(
    title="Vault Password Access Service",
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
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.post("/auth")
async def auth(request: AuthRequest):
    """Auth endpoint to get a JWT token"""
    try:
        if not await validate_client_credentials(request.client_id, request.client_secret):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid client ID or secret",
            )

        # Create a JWT token
        now = datetime.now(timezone.utc)
        payload = {
            "sub": request.client_id,
            "iat": now,
            "exp": now + timedelta(minutes=settings.jwt_expiration_minutes),
            "iss": "Vault Password Access Service",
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


@app.post("/create-client")
async def create_client(request: CreateClientRequest):
    """Create a new client"""
    start_time = time.time()

    try:
        # Create client in Vault
        client_secret = secrets.token_hex(32)

        if await vault_client.get_secret(f"clients/{request.client_id}"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Client already exists",
            )

        # create client in Vault
        await vault_client.set_secret(f"clients/{request.client_id}", client_secret)

        logger.info(
            "Client created successfully",
            client_id=request.client_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        REQUEST_COUNT.labels(method="POST", endpoint="/create-client", status="200").inc()
        VAULT_OPERATIONS.labels(
            operation="create_client", client_id=request.client_id, status="success"
        ).inc()

        return CreateClientResponse(
            status="success",
            client_secret=client_secret,
            client_id=request.client_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Failed to create client", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/create-client", status="500").inc()
        VAULT_OPERATIONS.labels(
            operation="create_client", client_id=request.client_id, status="error"
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create client",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/create-client").observe(
            time.time() - start_time
        )


@app.post("/get-pwd", response_model=SecretResponse)
async def get_pwd(request: SecretRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)):
    """Retrieve a secret from Vault and return it wrapped"""
    start_time = time.time()

    try:
        # Verify client access
        # if not verify_client_access(request.client_id, request.secret_path):
        #     raise HTTPException(
        #         status_code=status.HTTP_403_FORBIDDEN,
        #         detail="Access denied to this secret",
        #     )

        # Get secret from Vault
        secret_data = await vault_client.get_secret(f"{request.client_id}/{request.secret_path}")

        # # Wrap the secret
        # wrapped_token = await vault_client.wrap_secret(secret_data, request.wrap_ttl)

        # Log the operation (without secret values)
        logger.info(
            "Secret retrieved and wrapped",
            client_id=request.client_id,
            secret_path=request.secret_path,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        # Update metrics
        REQUEST_COUNT.labels(method="POST", endpoint="/get-pwd", status="200").inc()
        VAULT_OPERATIONS.labels(
            operation="get_secret", client_id=request.client_id, status="success"
        ).inc()

        return SecretResponse(
            # ttl=300,  # 5 minutes default
            secret_data=secret_data,
            creation_time=datetime.now(timezone.utc).isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/get-pwd", status="500").inc()
        VAULT_OPERATIONS.labels(
            operation="get_secret", client_id=request.client_id, status="error"
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/get-pwd").observe(
            time.time() - start_time
        )


@app.post("/generate-pwd-file")
async def generate_pwd_file(request: GeneratePwdFileRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)):
    """Generate a password file"""
    start_time = time.time()
    #  get password from Vault
    try:
        path = f"{request.client_id}"
        if request.account_id:
            path += f"/{request.account_id}"
        path += "/PASSWORD"
        password = await vault_client.get_secret(path)
        file_name = f".password_verification"
        buf = io.BytesIO(password.encode("utf-8"))
        return StreamingResponse(buf, media_type="text/plain", headers={"Content-Disposition": f"attachment; filename={file_name}"})
        
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )


@app.post("/set-pwd")
async def set_pwd(request: SetSecretRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)):
    """Set a secret in Vault"""
    start_time = time.time()
    
    try:

        # Verify client access
        # if not (verify_client_id(request.client_id, claims) and verify_client_access(request.client_id, request.secret_path)):
        #     raise HTTPException(
        #         status_code=status.HTTP_403_FORBIDDEN,
        #         detail="Access denied to this secret",
        #     )

        # Set secret in Vault
        await vault_client.set_secret(f"{request.client_id}/{request.secret_path}", request.secret_data)

        logger.info(
            "Secret set successfully",
            client_id=request.client_id,
            secret_path=request.secret_path,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        REQUEST_COUNT.labels(method="POST", endpoint="/set-pwd", status="200").inc()
        VAULT_OPERATIONS.labels(
            operation="set_secret", client_id=request.client_id, status="success"
        ).inc()

        return SetSecretResponse(
            status="success",
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/set-pwd", status="500").inc()
        VAULT_OPERATIONS.labels(
            operation="set_secret", client_id=request.client_id, status="error"
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/set-pwd").observe(
            time.time() - start_time
        )


@app.post("/set-pwds")
async def set_pwds(request: SetPwdsRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)):
    """Set multiple secrets in Vault"""
    start_time = time.time()
    
    try:
        await vault_client.set_secret(f"{request.client_id}/{request.secret_path}", request.secret_data)
        await vault_client.set_secret(f"{request.client_id}/{request.secret_path}/raw_password", request.raw_password)

        logger.info(
            "Secrets set successfully",
            client_id=request.client_id,
            secret_path=request.secret_path,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        REQUEST_COUNT.labels(method="POST", endpoint="/set-pwds", status="200").inc()
        VAULT_OPERATIONS.labels(
            operation="set_secrets", client_id=request.client_id, status="success"
        ).inc()

        return SetPwdsResponse(
            status="success",
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/set-pwds", status="500").inc()
        VAULT_OPERATIONS.labels(
            operation="set_secrets", client_id=request.client_id, status="error"
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/set-pwds").observe(
            time.time() - start_time
        )


@app.post("/get-pwds")
async def get_pwds(request: SecretRequest, claims: Dict[str, Any] = Depends(verify_jwt_token)):
    """Get multiple secrets from Vault"""
    start_time = time.time()
    
    try:
        secret_data = await vault_client.get_secret(f"{request.client_id}/{request.secret_path}")
        raw_password = await vault_client.get_secret(f"{request.client_id}/{request.secret_path}/raw_password")
        return GetPwdsResponse(
            status="success",
            secret_data=secret_data,
            raw_password=raw_password,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("Unexpected error", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/get-pwds", status="500").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/get-pwds").observe(
            time.time() - start_time
        )


@app.post("/unwrap-pwd")
async def unwrap_pwd(wrapped_token: str, claims: Dict[str, Any] = Depends(verify_jwt_token)):
    """Unwrap a response-wrapped token to get the actual secret"""
    start_time = time.time()

    try:
        secret_data = await vault_client.unwrap_secret(wrapped_token)

        logger.info(
            "Token unwrapped successfully",
            client_id=claims.get("client_id"),
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        REQUEST_COUNT.labels(method="POST", endpoint="/unwrap-pwd", status="200").inc()

        return {"secret": secret_data}

    except Exception as e:
        logger.error("Failed to unwrap token", error=str(e))
        REQUEST_COUNT.labels(method="POST", endpoint="/unwrap-pwd", status="500").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to unwrap token",
        )
    finally:
        REQUEST_DURATION.labels(method="POST", endpoint="/unwrap-pwd").observe(
            time.time() - start_time
        )

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main_pwd:app",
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