"""Test-only session storage. Production never accepts unverified Windows ACLs."""
import os

from app_proxy_consumption import ConsumptionStore


class FixtureStore(ConsumptionStore):
    """Exercise record and race handling inside the test's temporary directory."""

    def _ensure(self):
        if os.name == "posix":
            return super()._ensure()
        self.directory.mkdir(parents=True, exist_ok=True)
        return self.directory
