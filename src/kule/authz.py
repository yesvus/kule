"""Deny-by-default, group-based authorization for tool tiers.

Each tool carries exactly one tier tag. A caller may use a tier only if the
token's groups claim contains the required group. The ``exec`` tier also requires
its own group and enablement flag. Untagged tools are never callable.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .hosts import HostConfig, HostRegistry

READ, OPERATE, EXEC = "read", "operate", "exec"
TIERS = (READ, OPERATE, EXEC)
HOST_SCOPED = "host-scoped"


class HostOperation(StrEnum):
    READ = "read"
    EXEC = "exec"


@dataclass(frozen=True)
class Caller:
    subject: str
    username: str
    groups: frozenset[str]


def normalize_groups(raw: Any) -> frozenset[str]:
    """Accept a string or a list of strings; anything else means no groups."""
    if isinstance(raw, str):
        return frozenset([raw])
    if isinstance(raw, list):
        return frozenset(g for g in raw if isinstance(g, str))
    return frozenset()


@dataclass(frozen=True)
class Policy:
    required_group: str
    exec_group: str
    exec_enabled: bool
    groups_claim: str = "groups"

    def __post_init__(self) -> None:
        for name in ("required_group", "exec_group", "groups_claim"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if self.required_group == self.exec_group:
            raise ValueError("required and exec groups must differ")
        if not isinstance(self.exec_enabled, bool):
            raise ValueError("exec_enabled must be a bool")

    def caller_from_claims(self, claims: Mapping[str, Any] | None) -> Caller | None:
        if not claims:
            return None
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            return None
        groups = normalize_groups(claims.get(self.groups_claim))
        username = claims.get("preferred_username") or claims.get("email") or sub
        return Caller(subject=sub, username=str(username), groups=groups)

    def tier_of(self, tags: Iterable[str]) -> str | None:
        found = [t for t in tags if t in TIERS]
        return found[0] if len(found) == 1 else None

    def allows(self, caller: Caller | None, tags: Iterable[str]) -> tuple[bool, str]:
        if caller is None:
            return False, "unauthenticated"
        tier = self.tier_of(tags)
        if tier is None:
            return False, "tool has no single tier tag"
        if self.required_group not in caller.groups:
            return False, f"caller is not in {self.required_group}"
        if tier == EXEC:
            if not self.exec_enabled:
                return False, "exec tier is disabled"
            if self.exec_group not in caller.groups:
                return False, f"caller is not in {self.exec_group}"
        return True, "ok"

    def allows_host(
        self,
        caller: Caller | None,
        registry: HostRegistry | None,
        host_id: str | None,
        operation: HostOperation | str,
    ) -> tuple[bool, str]:
        """Evaluate caller x host_id x operation fail-closed."""
        if caller is None:
            return False, "unauthenticated"
        if registry is None:
            return False, "host registry unavailable"
        if not isinstance(operation, str):
            return False, "unknown host operation"
        try:
            op = operation if isinstance(operation, HostOperation) else HostOperation(operation)
        except ValueError:
            return False, f"unknown host operation '{operation}'"
        if not isinstance(host_id, str) or not host_id:
            return False, "missing host_id"
        host = registry.get(host_id)
        if host is None:
            return False, f"unknown host '{host_id}'"
        if op is HostOperation.READ:
            if not host.policy.read_groups:
                return False, f"no read groups configured for host '{host_id}'"
            if not (caller.groups & host.policy.read_groups):
                return False, f"caller is not authorized to read host '{host_id}'"
            return True, "ok"
        if not self.exec_enabled:
            return False, "exec tier is disabled"
        if not host.policy.exec_enabled:
            return False, f"exec is disabled for host '{host_id}'"
        if not host.policy.exec_groups:
            return False, f"no exec groups configured for host '{host_id}'"
        if not (caller.groups & host.policy.exec_groups):
            return False, f"caller is not authorized to exec on host '{host_id}'"
        return True, "ok"

    def authorized_hosts(
        self,
        caller: Caller | None,
        registry: HostRegistry | None,
        operation: HostOperation | str = HostOperation.READ,
    ) -> tuple[HostConfig, ...]:
        """Return only hosts the caller is authorized to access for operation."""
        if caller is None or registry is None:
            return ()
        return tuple(
            host
            for host in registry
            if self.allows_host(caller, registry, host.host_id, operation)[0]
        )
