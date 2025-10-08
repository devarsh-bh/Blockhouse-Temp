import httpx
import time
from typing import Dict, Any
from fastapi import HTTPException, status

# Vault client
class VaultClient:
    def __init__(self, vault_settings: dict, logger):
        self.settings = vault_settings
        self.base_url = vault_settings["vault_url"]
        self.token = None
        # In production, use proper certificates
        self.client = httpx.AsyncClient(verify=False, base_url=self.base_url)
        self.logger = logger.bind(module="VaultClient")

    async def authenticate(self):
        """Authenticate with Vault using AppRole"""
        try:
            auth_data = {"role_id": self.settings["role_id"], "secret_id": self.settings["secret_id"]}
            self.logger.info("Authenticating with Vault", auth_data=auth_data)

            response = await self.client.post(
                "/v1/auth/approle/login", json=auth_data
            )
            response.raise_for_status()

            result = response.json()
            self.token = result["auth"]["client_token"]

            self.logger.info("Successfully authenticated with Vault")
            return True

        except Exception as e:
            self.logger.error("Failed to authenticate with Vault", error=str(e))
            return False

    async def refresh_token(self):
        """Refresh the token"""
        # if (self.token and self.token.exp < time.time() + 60) or not self.token:
        #     await self.authenticate()
        await self.authenticate()
    
    async def get_secret(self, path: str) -> Dict[str, Any]:
        """Retrieve secret from Vault"""
        await self.refresh_token()

        headers = {"X-Vault-Token": self.token}

        try:
            response = await self.client.get(
                f"/v1/secret/data/{path}", headers=headers
            )
            response.raise_for_status()

            result = response.json()
            return result["data"]["data"]

        except Exception as e:
            return None

    async def set_secret(self, path: str, secret_data: Dict[str, Any]):
        """Set a secret in Vault"""
        await self.refresh_token()

        headers = {"X-Vault-Token": self.token}

        payload = {"data": secret_data}
        
        try:
            response = await self.client.post(
                f"/v1/secret/data/{path}", headers=headers, json=payload
            )
            response.raise_for_status()
            
            return response
        
        except Exception as e:
            self.logger.error("Failed to set secret", path=path, error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to set secret: {str(e)}",
            )

    async def get_client_yaml(self, client_id: str, account_id: str) -> str:
        """Get all client api keys and create a YAML file"""
        await self.refresh_token()
            
        headers = {"X-Vault-Token": self.token}
        try:
            # Get all connector folders under client_id/account_id/
            response = await self.client.get(
                f"/v1/secret/metadata/{client_id}/{account_id}/", 
                headers=headers
            )
            response.raise_for_status()
            
            result = response.json()
            connectors = result.get("data", {}).get("keys", [])
            print(f"Found connectors: {connectors}")
            
            yaml_content = "connectors:\n"
            
            for connector in connectors:
                # Remove trailing slash if present
                connector = connector.rstrip('/')
                print(f"Processing connector: {connector}")
                
                # Get all secrets under client_id/account_id/connector/
                secrets_response = await self.client.get(
                    f"/v1/secret/metadata/{client_id}/{account_id}/{connector}/", 
                    headers=headers
                )
                secrets_response.raise_for_status()
                
                secrets_result = secrets_response.json()
                secret_keys = secrets_result.get("data", {}).get("keys", [])
                print(f"Found secret keys for {connector}: {secret_keys}")

                if secret_keys:
                    yaml_content += f"  {connector}:\n"
                    
                    # Get each secret and add to YAML
                    for secret_key in secret_keys:
                        # Remove trailing slash if present
                        secret_key = secret_key.rstrip('/')
                        
                        # skip signing-key
                        if secret_key == "signing-key":
                            continue

                        path = f"{client_id}/{account_id}/{connector}/{secret_key}"
                        secret_data = await self.get_secret(path)
                        
                        if secret_data:
                            # If secret_data is a dict, add each key-value pair
                            if isinstance(secret_data, dict):
                                for key, value in secret_data.items():
                                    yaml_content += f"    {key}: {value}\n"
                            else:
                                # If secret_data is a single value, use the secret_key as the key
                                yaml_content += f"    {secret_key}: {secret_data}\n"
            
            return yaml_content

        except Exception as e:
            self.logger.error("Failed to get client's YAML file", client_id=client_id, account_id=account_id, error=str(e))
            raise e

    async def unwrap_secret(self, wrapped_token: str) -> Dict[str, Any]:
        """Unwrap a response-wrapped token to get the actual secret"""
        await self.refresh_token()

        headers = {"X-Vault-Token": self.token}

        try:
            response = await self.client.post(
                f"/v1/sys/wrapping/unwrap",
                headers=headers,
                json={"token": wrapped_token},
            )
            response.raise_for_status()

            result = response.json()
            return result["data"]

        except Exception as e:
            self.logger.error("Failed to unwrap secret", error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to unwrap secret: {str(e)}",
            )