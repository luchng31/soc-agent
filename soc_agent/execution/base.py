"""Actuator protocol and normalized actuation result."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable


class ExecutionError(RuntimeError):
    pass


class ExecutionConfigError(ExecutionError):
    pass


@dataclass(frozen=True)
class ActuationRequest:
    action_id: str
    action_type: str
    target: dict[str, Any]
    params: dict[str, Any] = field(default_factory=dict)
    case_id: str | None = None
    trace_id: str = "execution"
    ttl_seconds: int = 900
    idempotency_key: str = ""
    dry_run: bool = False


@dataclass(frozen=True)
class ActuationResult:
    ok: bool
    adapter: str
    mode: str
    action_id: str
    target: dict[str, Any]
    ttl_seconds: int
    external_id: str | None = None
    error: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "adapter": self.adapter,
            "mode": self.mode,
            "action_id": self.action_id,
            "target": dict(self.target),
            "ttl_seconds": self.ttl_seconds,
            "external_id": self.external_id,
            "error": self.error,
            "details": dict(self.details),
        }


@runtime_checkable
class Actuator(Protocol):
    name: str
    mode: str

    def supports(self, action_type: str) -> bool:
        """Return true when this adapter can attempt the action type."""
        ...

    def apply(self, request: ActuationRequest) -> ActuationResult:
        """Perform the side effect; the caller owns policy and audit."""
        ...

    def rollback(self, request: ActuationRequest) -> ActuationResult:
        """Best-effort reversal; callers must still verify the external state."""
        ...

    def health(self) -> dict[str, Any]:
        """Return a small JSON-safe health snapshot."""
        ...


class ActuatorRegistry:
    def __init__(self) -> None:
        self._actuators: dict[str, Actuator] = {}

    def register(self, actuator: Actuator) -> None:
        name = str(actuator.name).strip()
        if not name:
            raise ExecutionConfigError("actuator name is required")
        if name in self._actuators:
            raise ExecutionConfigError(f"actuator already registered: {name}")
        self._actuators[name] = actuator

    def get(self, name: str) -> Actuator:
        actuator = self._actuators.get(name)
        if actuator is None:
            raise ExecutionConfigError(f"unknown actuator: {name}")
        return actuator

    def names(self) -> list[str]:
        return sorted(self._actuators)


class UnconfiguredActuator:
    """Placeholder used when no execution gateway is configured.

    The application still starts, but every actuation attempt fails
    explicitly instead of pretending to execute. ``block_ip`` actions
    can still be served by the local firewall executor in this state.
    """

    name = "gateway"
    mode = "unconfigured"

    def supports(self, action_type: str) -> bool:
        return False

    def _failure(self, request: ActuationRequest) -> ActuationResult:
        return ActuationResult(
            ok=False,
            adapter=self.name,
            mode=self.mode,
            action_id=request.action_id,
            target=dict(request.target),
            ttl_seconds=request.ttl_seconds,
            error="execution_gateway_not_configured",
            details={"dry_run": request.dry_run},
        )

    def apply(self, request: ActuationRequest) -> ActuationResult:
        return self._failure(request)

    def rollback(self, request: ActuationRequest) -> ActuationResult:
        return self._failure(request)

    def health(self) -> dict[str, Any]:
        return {"status": "error", "mode": self.mode}
