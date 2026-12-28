"""Execution actuator extension points.

``actions.execute_action`` still owns policy, approval and audit.  An actuator
only performs the external side effect (WAF block, EDR isolate, AD disable,
ticket, notification) and returns a normalized result.  The HTTP gateway
adapter is the reference actuator; without a configured gateway every
actuation fails explicitly instead of being simulated.
"""

from .base import (
    ActuationRequest,
    ActuationResult,
    Actuator,
    ActuatorRegistry,
    ExecutionConfigError,
    ExecutionError,
    UnconfiguredActuator,
)
from .factory import build_actuator
from .http_gateway import HttpGatewayActuator

__all__ = [
    "ActuationRequest",
    "ActuationResult",
    "Actuator",
    "ActuatorRegistry",
    "ExecutionConfigError",
    "ExecutionError",
    "HttpGatewayActuator",
    "UnconfiguredActuator",
    "build_actuator",
]
