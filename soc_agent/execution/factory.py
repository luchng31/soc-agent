"""Build the configured actuator without importing vendor SDKs."""

from __future__ import annotations

from ..config import Settings
from .base import Actuator, ExecutionConfigError, UnconfiguredActuator
from .http_gateway import HttpGatewayActuator


def build_actuator(settings: Settings) -> Actuator:
    mode = (settings.execution_mode or "gateway").strip().lower()
    if mode == "gateway":
        if not settings.execution_gateway_url:
            return UnconfiguredActuator()
        return HttpGatewayActuator(
            settings.execution_gateway_url,
            token=settings.execution_gateway_token,
            hmac_secret=settings.execution_gateway_hmac_secret,
            timeout=settings.execution_gateway_timeout,
        )
    if mode == "simulated":
        raise ExecutionConfigError(
            "simulated execution mode has been removed; "
            "set SOC_EXECUTION_MODE=gateway and SOC_EXECUTION_GATEWAY_URL"
        )
    raise ExecutionConfigError(f"unknown SOC_EXECUTION_MODE: {mode}")
