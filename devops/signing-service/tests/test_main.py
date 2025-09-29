"""
Tests for the Signing Service API
"""

import pytest
import json
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock
from main import app

client = TestClient(app)

class TestHealthEndpoint:
    def test_health_check(self):
        with patch('main.vault_client.authenticate', return_value=True):
            response = client.get("/health")
            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "healthy"
            assert data["vault_connected"] == True

    def test_health_check_vault_down(self):
        with patch('main.vault_client.authenticate', return_value=False):
            response = client.get("/health")
            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "unhealthy"
            assert data["vault_connected"] == False

class TestMetricsEndpoint:
    def test_metrics_endpoint(self):
        response = client.get("/metrics")
        assert response.status_code == 200
        assert "signing_service_requests_total" in response.text

class TestSecretEndpoints:
    def test_get_secret_success(self):
        mock_secret_data = {"api_key": "test-key-12345"}
        
        with patch('main.verify_jwt_token', return_value={"client_id": "ClientA"}):
            with patch('main.verify_client_access', return_value=True):
                with patch('main.vault_client.get_secret', return_value=mock_secret_data):
                    with patch('main.vault_client.wrap_secret', return_value="wrapped-token-123"):
                        response = client.post(
                            "/secrets",
                            json={
                                "secret_path": "secret/data/ClientA/api-key",
                                "client_id": "ClientA",
                                "wrap_ttl": "5m"
                            }
                        )
                        
                        assert response.status_code == 200
                        data = response.json()
                        assert "wrapped_token" in data
                        assert data["wrapped_token"] == "wrapped-token-123"

    def test_get_secret_access_denied(self):
        with patch('main.verify_jwt_token', return_value={"client_id": "ClientA"}):
            with patch('main.verify_client_access', return_value=False):
                response = client.post(
                    "/secrets",
                    json={
                        "secret_path": "secret/data/ClientB/api-key",
                        "client_id": "ClientA",
                        "wrap_ttl": "5m"
                    }
                )
                
                assert response.status_code == 403
                assert "Access denied" in response.json()["detail"]

    def test_get_secret_invalid_token(self):
        with patch('main.verify_jwt_token', side_effect=Exception("Invalid token")):
            response = client.post(
                "/secrets",
                json={
                    "secret_path": "secret/data/ClientA/api-key",
                    "client_id": "ClientA",
                    "wrap_ttl": "5m"
                }
            )
            
            assert response.status_code == 401

    def test_unwrap_token_success(self):
        mock_secret_data = {"api_key": "test-key-12345"}
        
        with patch('main.verify_jwt_token', return_value={"client_id": "ClientA"}):
            with patch('main.vault_client.client.post') as mock_post:
                mock_response = MagicMock()
                mock_response.json.return_value = {"data": mock_secret_data}
                mock_response.raise_for_status.return_value = None
                mock_post.return_value = mock_response
                
                response = client.post(
                    "/unwrap",
                    json={"wrapped_token": "wrapped-token-123"}
                )
                
                assert response.status_code == 200
                data = response.json()
                assert data["secret"] == mock_secret_data

class TestClientAccess:
    def test_verify_client_access_clienta(self):
        from main import verify_client_access
        
        # ClientA should have access to ClientA secrets
        assert verify_client_access("ClientA", "secret/data/ClientA/api-key") == True
        assert verify_client_access("ClientA", "secret/data/ClientA/private-key") == True
        
        # ClientA should not have access to ClientB secrets
        assert verify_client_access("ClientA", "secret/data/ClientB/api-key") == False

    def test_verify_client_access_clientb(self):
        from main import verify_client_access
        
        # ClientB should have access to ClientB secrets
        assert verify_client_access("ClientB", "secret/data/ClientB/api-key") == True
        
        # ClientB should not have access to ClientA secrets
        assert verify_client_access("ClientB", "secret/data/ClientA/api-key") == False

    def test_verify_client_access_dev(self):
        from main import verify_client_access
        
        # Dev environment should have broader access
        assert verify_client_access("hummingbot-dev", "secret/data/ClientA/api-key") == True
        assert verify_client_access("hummingbot-dev", "secret/data/ClientB/api-key") == True

if __name__ == "__main__":
    pytest.main([__file__])
