from pydantic import BaseModel, Field
from typing import Dict, Any

# Pydantic models
class AuthRequest(BaseModel):
    client_id: str = Field(..., description="Client ID")
    client_secret: str = Field(..., description="Client secret")

class CreateClientRequest(BaseModel):
    client_id: str = Field(..., description="Client ID")

class CreateClientResponse(BaseModel):
    status: str
    client_secret: str
    client_id: str
    timestamp: str

class SecretRequest(BaseModel):
    secret_path: str = Field(..., description="Path to the secret in Vault")
    client_id: str = Field(..., description="Client identifier")
    # wrap_ttl: Optional[str] = Field("5m", description="Response wrapping TTL")

class SecretResponse(BaseModel):
    secret_data: str = Field(
        ..., description="Response-wrapped token containing the secret"
    )
    # ttl: int = Field(..., description="Time to live in seconds")
    creation_time: str = Field(..., description="Token creation timestamp")

class SetSecretRequest(BaseModel):
    secret_path: str = Field(..., description="Path to the secret in Vault")
    client_id: str = Field(..., description="Client identifier")
    secret_data: str = Field(..., description="Secret data")
    # ttl: Optional[str] = Field("5m", description="Response wrapping TTL")

class SetSecretResponse(BaseModel):
    status: str
    timestamp: str

class GetClientYAMLRequest(BaseModel):
    client_id: str = Field(..., description="Client identifier")
    account_id: str = Field(None, description="Account identifier")

class HealthResponse(BaseModel):
    status: str
    vault_connected: bool
    timestamp: str

class GeneratePwdFileRequest(BaseModel):
    client_id: str = Field(..., description="Client identifier")
    account_id: str = Field(..., description="Account identifier")

class SetPwdsRequest(BaseModel):
    client_id: str = Field(..., description="Client identifier")
    secret_path: str = Field(..., description="Path to the secret in Vault")
    secret_data: str = Field(..., description="Secret data")
    raw_password: str = Field(..., description="Raw password")

class SetPwdsResponse(BaseModel):
    status: str
    timestamp: str

class GetPwdsResponse(BaseModel):
    status: str
    timestamp: str
    secret_data: str
    raw_password: str