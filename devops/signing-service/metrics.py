from prometheus_client import Counter, Histogram

# Prometheus metrics
REQUEST_COUNT = Counter(
    "signing_service_requests_total", "Total requests", ["method", "endpoint", "status"]
)
REQUEST_DURATION = Histogram(
    "signing_service_request_duration_seconds",
    "Request duration",
    ["method", "endpoint"],
)
VAULT_OPERATIONS = Counter(
    "vault_operations_total", "Vault operations", ["operation", "client_id", "status"]
)