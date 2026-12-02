"""Per-URL circuit breaker for backend MCP connections.

Tracks consecutive failures per backend URL. After ``failure_threshold``
consecutive failures the circuit opens and immediately rejects calls for
``cooldown_seconds``.  After cooldown, one probe call is allowed through
(half-open); success closes the circuit, failure re-opens it.

All state is in-memory (single event loop, no locking needed).  Timing
uses ``time.monotonic`` so clock adjustments cannot extend a cooldown.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from enum import Enum

from ..logsafe import safe_url

logger = logging.getLogger(__name__)

StateChangeCallback = Callable[[str, "State", "State"], None]

DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_COOLDOWN_SECONDS = 60.0


class State(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class _CircuitState:
    """Mutable state for one circuit (one backend URL)."""

    __slots__ = (
        "consecutive_failures",
        "opened_at",
        "probe_in_flight",
        "state",
    )

    def __init__(self) -> None:
        self.state = State.CLOSED
        self.consecutive_failures = 0
        self.opened_at = 0.0
        self.probe_in_flight = False


class CircuitBreaker:
    """Circuit breaker registry keyed by backend URL."""

    def __init__(
        self,
        failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
    ) -> None:
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._circuits: dict[str, _CircuitState] = {}
        self._on_state_change_callbacks: list[StateChangeCallback] = []

    def on_state_change(self, callback: StateChangeCallback) -> None:
        """Register a callback fired on every circuit state transition.

        Signature: ``callback(url, old_state, new_state)``
        """
        self._on_state_change_callbacks.append(callback)

    def _notify(self, url: str, old: State, new: State) -> None:
        for cb in self._on_state_change_callbacks:
            try:
                cb(url, old, new)
            except Exception:
                # logsafe: ours — the callbacks are the gateway's own
                # nosemgrep: trentina-log-exception-text -- logsafe: ours
                logger.warning("circuit: state-change callback failed", exc_info=True)

    def _get(self, url: str) -> _CircuitState:
        circuit = self._circuits.get(url)
        if circuit is None:
            circuit = _CircuitState()
            self._circuits[url] = circuit
        return circuit

    def allow(self, url: str) -> bool:
        """Return True if a call to *url* should proceed.

        - Closed: always allowed.
        - Open: blocked until cooldown expires, then one probe is allowed
          (transition to half-open).
        - Half-open: blocked if a probe is already in flight.
        """
        circuit = self._get(url)

        if circuit.state is State.CLOSED:
            return True

        if circuit.state is State.OPEN:
            elapsed = time.monotonic() - circuit.opened_at
            if elapsed < self._cooldown:
                return False
            circuit.state = State.HALF_OPEN
            circuit.probe_in_flight = True
            logger.info("circuit: %s half-open, allowing probe", safe_url(url))
            self._notify(url, State.OPEN, State.HALF_OPEN)
            return True

        if circuit.probe_in_flight:
            return False
        circuit.probe_in_flight = True
        return True

    def record_success(self, url: str) -> None:
        """Record a successful call — reset failures and close the circuit."""
        circuit = self._get(url)
        old_state = circuit.state
        circuit.consecutive_failures = 0
        circuit.probe_in_flight = False
        circuit.state = State.CLOSED
        if old_state is not State.CLOSED:
            logger.info("circuit: %s closed after successful probe", safe_url(url))
            self._notify(url, old_state, State.CLOSED)

    def record_failure(self, url: str) -> None:
        """Record a failed call — increment counter, open if threshold reached."""
        circuit = self._get(url)
        old_state = circuit.state
        circuit.consecutive_failures += 1
        circuit.probe_in_flight = False

        if old_state is State.HALF_OPEN:
            circuit.state = State.OPEN
            circuit.opened_at = time.monotonic()
            logger.warning("circuit: %s re-opened after failed probe", safe_url(url))
            self._notify(url, old_state, State.OPEN)
            return

        if circuit.consecutive_failures >= self._threshold:
            circuit.state = State.OPEN
            circuit.opened_at = time.monotonic()
            logger.warning(
                "circuit: %s opened after %d consecutive failures",
                safe_url(url),
                circuit.consecutive_failures,
            )
            if old_state is not State.OPEN:
                self._notify(url, old_state, State.OPEN)

    def get_state(self, url: str) -> State:
        """Return the current state for *url* (for diagnostics/logging)."""
        return self._get(url).state

    def close(self, url: str, was: State) -> None:
        """Announce that a circuit :meth:`reset` while ``was`` is closed again.

        ``reset`` drops the circuit without a transition, so its listeners
        never hear that a backend is back. ``reconnect_backend`` calls this
        once its fresh probe succeeds, which tells every profile on the URL
        through the same wiring that told them it went down (a2159).
        """
        circuit = self._get(url)
        circuit.consecutive_failures = 0
        circuit.probe_in_flight = False
        circuit.state = State.CLOSED
        if was is not State.CLOSED:
            self._notify(url, was, State.CLOSED)

    def reset(self, url: str | None = None) -> None:
        """Reset one circuit or all circuits (for testing)."""
        if url is None:
            self._circuits.clear()
        else:
            self._circuits.pop(url, None)


breaker = CircuitBreaker()
