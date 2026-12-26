"""Server-side replay guard.

Provides an atomic check-and-mark ("attempt") over one-time challenge tokens so
that duplicate authenticated requests cannot bypass the replay check through
timing or concurrency. All mutating state is guarded by a single threading lock,
making validate-and-mutate atomic on the server.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class ReplayGuard:
    used_challenges: set = field(default_factory=set)
    challenge_times: dict = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    ttl_seconds: float = 300.0

    def register_challenge(self, challenge: str, timestamp: str) -> None:
        """Record issuance time of a challenge (POST /transactions). Does NOT mark used."""
        with self.lock:
            self.challenge_times[challenge] = time.time()

    def attempt(self, challenge: str) -> bool:
        """Atomically check-and-mark a challenge.

        Returns True when this is the first use (request allowed to proceed).
        Returns False when the challenge was already used (replay detected).
        """
        with self.lock:
            self._expire_locked()
            if challenge in self.used_challenges:
                return False
            self.used_challenges.add(challenge)
            return True

    def is_used(self, challenge: str) -> bool:
        with self.lock:
            return challenge in self.used_challenges

    def reset(self) -> None:
        with self.lock:
            self.used_challenges.clear()
            self.challenge_times.clear()

    def _expire_locked(self) -> None:
        now = time.time()
        dead = [
            c for c, t in self.challenge_times.items() if now - t > self.ttl_seconds
        ]
        for c in dead:
            self.challenge_times.pop(c, None)
            self.used_challenges.discard(c)
