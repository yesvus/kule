"""Configuration: non-secret settings from TOML, secrets from the environment."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .hosts import (
    HostConfig,
    HostPlatform,
    HostPolicy,
    HostRegistry,
    HostTransportType,
    SshTargetConfig,
)

# ChatGPT connector redirect URIs (OpenAI Apps SDK auth docs). Only these may
# be registered through dynamic client registration unless overridden.
DEFAULT_ALLOWED_CLIENT_REDIRECTS = [
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/*",
    # Claude.ai documented manual OAuth-client callback. Keep exact, not a domain wildcard.
    "https://claude.ai/api/mcp/auth_callback",
]

SECRET_ENV = {
    "client_secret": "KULE_OIDC_CLIENT_SECRET",
    "jwt_signing_key": "KULE_JWT_SIGNING_KEY",
}

# Existing installations can keep their state, audit chain and credentials
# until their configuration and persistent volume are explicitly migrated.
LEGACY_SECRET_ENV = {
    "client_secret": "OPERATOR_MCP_OIDC_CLIENT_SECRET",
    "jwt_signing_key": "OPERATOR_MCP_JWT_SIGNING_KEY",
}
LEGACY_STATE_DIR = Path("/var/lib/operator-mcp")
LEGACY_AUDIT_PATH = Path("/var/log/operator-mcp/audit.jsonl")
SINGLE_HOST_IMAGE_MARKER = Path("/usr/local/share/kule/SINGLE_HOST_IMAGE")


class ConfigError(ValueError):
    pass


def validate_k8s_api_url(raw: str, setting: str = "KULE_K8S_API_URL") -> str | None:
    """Return HTTPS-only API origin or None; reject empty query delimiters."""
    if not raw:
        return None
    if raw != raw.strip() or "?" in raw or "#" in raw:
        raise ConfigError(f"{setting} must be an HTTPS origin without query or fragment")
    base = raw.rstrip("/")
    try:
        parsed = urlsplit(base)
        port = parsed.port
    except ValueError:
        raise ConfigError(f"{setting} must be an HTTPS origin") from None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ConfigError(f"{setting} must be an HTTPS origin without a path")
    return base


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    # Allow a Pod listener only with an explicit opt-in; never broaden host defaults.
    allow_pod_bind: bool = False
    port: int = 8795
    public_url: str = ""
    state_dir: Path = LEGACY_STATE_DIR


@dataclass(frozen=True)
class AuthConfig:
    oidc_config_url: str = ""
    client_id: str = ""
    required_group: str = "mcp-operators"
    exec_group: str = "mcp-exec"
    groups_claim: str = "groups"
    allowed_client_redirect_uris: list[str] = field(
        default_factory=lambda: list(DEFAULT_ALLOWED_CLIENT_REDIRECTS)
    )
    client_secret: str = field(default="", repr=False)
    jwt_signing_key: str = field(default="", repr=False)
    workspace_group: str = "mcp-workspace"
    developer_group: str = "mcp-developers"
    breakglass_group: str = "mcp-breakglass"


@dataclass(frozen=True)
class AuditConfig:
    path: Path = LEGACY_AUDIT_PATH


REPO = r"yesvus/[a-z0-9-]{1,100}"
RUNNER = r"[a-z0-9][a-z0-9-]{0,30}"
MODEL = r"[A-Za-z0-9][A-Za-z0-9_-]*(?:[./][A-Za-z0-9][A-Za-z0-9_-]*)*"
BATCH_PATH = r"(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+"


@dataclass(frozen=True)
class OrchestratorConfig:
    enabled: bool = False
    group: str = "mcp-orchestrate"
    repos: tuple[str, ...] = ()
    runner_models: tuple[tuple[str, str], ...] = ()
    batch_dir: str = ""
    dispatch_script: str = "dispatch-job.sh"
    fix_script: str = "run-fix.sh"
    namespace: str = "tezgah"
    deployment: str = "deploy/tezgah"
    container: str = "opencode"


@dataclass(frozen=True)
class ToolsConfig:
    exec_enabled: bool = False
    scratch_dir: Path = LEGACY_STATE_DIR / "scratch"
    timeout_seconds: float = 30.0
    max_output_bytes: int = 64 * 1024
    workspace_enabled: bool = False
    developer_enabled: bool = False
    # General Developer/PR-worker activation stays off until ops#731 proves the
    # shared workspace UID/HOME no longer exposes operator credentials.
    developer_isolation_verified: bool = False
    breakglass_enabled: bool = False
    breakglass_max_ttl_seconds: int = 900
    orchestrator: OrchestratorConfig = field(default_factory=OrchestratorConfig)


@dataclass(frozen=True)
class Config:
    server: ServerConfig
    auth: AuthConfig
    audit: AuditConfig
    tools: ToolsConfig
    hosts: tuple[HostConfig, ...] = ()

    @property
    def kill_switch_path(self) -> Path:
        """If this file exists, every tool call is refused."""
        return self.server.state_dir / "DISABLED"

    def host_registry(self) -> HostRegistry:
        """Return an immutable HostRegistry built from configured hosts."""
        return HostRegistry(self.hosts)


def is_host_exec_enabled(cfg: Config, hosts: Iterable[HostConfig] | None = None) -> bool:
    """Return True when config enables host_exec (plus an exec host for multi-host)."""
    if not cfg.tools.exec_enabled:
        return False
    targets = cfg.hosts if hosts is None else hosts
    if hosts is None and not cfg.hosts:
        return True
    return any(host.policy.exec_enabled and bool(host.policy.exec_groups) for host in targets)


def _section(data: dict, name: str) -> dict:
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{name}] must be a table")
    return value


def _str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    return value


def _int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} must be an integer (unquoted)")
    return value


def _float(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"{name} must be a number (unquoted)")
    return float(value)


def _path(value: object, name: str) -> Path:
    text = _str(value, name)
    if not text.strip():
        raise ConfigError(f"{name} must not be empty")
    return Path(text)


def _bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} must be true or false (unquoted)")
    return value


def _string_list(value: object, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{name} must be an array of strings")
    return list(value)


def _secret_from_env(env: dict[str, str], name: str) -> str:
    current = env.get(SECRET_ENV[name], "")
    legacy = env.get(LEGACY_SECRET_ENV[name], "")
    if current and legacy and current != legacy:
        raise ConfigError(f"{name} has conflicting current and legacy environment values")
    return current or legacy


def is_single_host_image(env: dict[str, str] | None = None) -> bool:
    """A root-owned image marker cannot be disabled through environment overrides."""
    env = os.environ if env is None else env
    return SINGLE_HOST_IMAGE_MARKER.is_file() or env.get("KULE_SINGLE_HOST_IMAGE") == "1"


def validate_single_host_integrations(cfg: Config, env: dict[str, str] | None = None) -> bool:
    """Fail closed on unsupported public-image integration configuration."""
    env = os.environ if env is None else env
    if not is_single_host_image(env):
        return False
    if (
        cfg.tools.workspace_enabled
        or cfg.tools.developer_enabled
        or cfg.tools.orchestrator.enabled
        or env.get("KULE_K8S_API_URL")
        or any(
            env.get(flag) == "1"
            for flag in (
                "KULE_K8S_UPSTREAM_ENABLED",
                "KULE_ARGOCD_UPSTREAM_ENABLED",
                "KULE_OPENHANDS_ENABLED",
            )
        )
    ):
        raise ConfigError(
            "Single-host Kule image cannot enable Kubernetes, workspace, or agent integrations"
        )
    return True


_HOST_KEYS = frozenset({"host_id", "transport", "platform", "description", "ssh", "policy"})
_SSH_KEYS = frozenset({"host", "user", "port", "key_path", "known_hosts_path"})
_POLICY_KEYS = frozenset({"read_groups", "exec_groups", "exec_enabled"})


def _reject_unknown_keys(table: dict, allowed: frozenset[str], name: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"{name} has unknown setting(s): {', '.join(unknown)}")


def _parse_hosts(data: dict) -> tuple[HostConfig, ...]:
    raw_hosts = data.get("hosts")
    if raw_hosts is None:
        return ()
    if not isinstance(raw_hosts, list):
        raise ConfigError("[[hosts]] must be an array of host tables")
    parsed: list[HostConfig] = []
    for idx, entry in enumerate(raw_hosts):
        prefix = f"hosts[{idx}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{prefix} must be a table")
        _reject_unknown_keys(entry, _HOST_KEYS, prefix)
        host_id = _str(entry.get("host_id"), f"{prefix}.host_id")
        transport_raw = _str(entry.get("transport", "ssh"), f"{prefix}.transport")
        try:
            transport = HostTransportType(transport_raw)
        except ValueError:
            raise ConfigError(f"{prefix}.transport must be 'ssh'") from None
        platform_raw = _str(entry.get("platform"), f"{prefix}.platform")
        try:
            platform = HostPlatform(platform_raw)
        except ValueError:
            raise ConfigError(f"{prefix}.platform must be 'linux' or 'macos'") from None
        description = _str(entry.get("description", ""), f"{prefix}.description")

        ssh_raw = entry.get("ssh")
        if not isinstance(ssh_raw, dict):
            raise ConfigError(f"{prefix}.ssh must be a table")
        _reject_unknown_keys(ssh_raw, _SSH_KEYS, f"{prefix}.ssh")

        policy_raw = entry.get("policy", {})
        if not isinstance(policy_raw, dict):
            raise ConfigError(f"{prefix}.policy must be a table")
        _reject_unknown_keys(policy_raw, _POLICY_KEYS, f"{prefix}.policy")

        try:
            ssh = SshTargetConfig(
                host=_str(ssh_raw.get("host"), f"{prefix}.ssh.host"),
                user=_str(ssh_raw.get("user"), f"{prefix}.ssh.user"),
                key_path=_path(ssh_raw.get("key_path"), f"{prefix}.ssh.key_path"),
                known_hosts_path=_path(
                    ssh_raw.get("known_hosts_path"), f"{prefix}.ssh.known_hosts_path"
                ),
                port=_int(ssh_raw.get("port", 22), f"{prefix}.ssh.port"),
            )
            policy = HostPolicy(
                read_groups=frozenset(
                    _string_list(policy_raw.get("read_groups", []), f"{prefix}.policy.read_groups")
                ),
                exec_groups=frozenset(
                    _string_list(policy_raw.get("exec_groups", []), f"{prefix}.policy.exec_groups")
                ),
                exec_enabled=_bool(
                    policy_raw.get("exec_enabled", False), f"{prefix}.policy.exec_enabled"
                ),
            )
            parsed.append(
                HostConfig(
                    host_id=host_id,
                    transport=transport,
                    platform=platform,
                    ssh=ssh,
                    policy=policy,
                    description=description,
                )
            )
        except ValueError as exc:
            raise ConfigError(f"{prefix}: {exc}") from None
    try:
        HostRegistry(parsed)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    return tuple(parsed)


def _parse_orchestrator(tools: dict) -> OrchestratorConfig:
    table = _section(tools, "orchestrator")
    pairs = _section(table, "runner_models")
    return OrchestratorConfig(
        enabled=_bool(table.get("enabled", False), "orchestrator.enabled"),
        group=_str(table.get("group", "mcp-orchestrate"), "orchestrator.group"),
        repos=tuple(_string_list(table.get("repos", []), "orchestrator.repos")),
        runner_models=tuple(
            (runner, model)
            for runner, models in pairs.items()
            for model in _string_list(models, "orchestrator.runner_models")
        ),
        dispatch_script=_str(
            table.get("dispatch_script", "dispatch-job.sh"), "orchestrator.dispatch_script"
        ),
        fix_script=_str(table.get("fix_script", "run-fix.sh"), "orchestrator.fix_script"),
        batch_dir=_str(table.get("batch_dir", ""), "orchestrator.batch_dir"),
        namespace=_str(table.get("namespace", "tezgah"), "orchestrator.namespace"),
        deployment=_str(table.get("deployment", "deploy/tezgah"), "orchestrator.deployment"),
        container=_str(table.get("container", "opencode"), "orchestrator.container"),
    )


def validate_orchestrator(cfg: Config) -> None:
    orchestrator = cfg.tools.orchestrator
    if not orchestrator.enabled:
        return
    auth = cfg.auth
    if orchestrator.group in {
        "",
        auth.required_group,
        auth.exec_group,
        auth.workspace_group,
        auth.developer_group,
        auth.breakglass_group,
    }:
        raise ConfigError("orchestrator.group must be a distinct IdP group")
    if cfg.hosts or cfg.tools.developer_enabled or cfg.tools.timeout_seconds < 15:
        raise ConfigError("orchestrator requires the legacy SSH target and at least 15s timeout")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    for key, pattern, value in (
        ("batch_dir", BATCH_PATH, orchestrator.batch_dir),
        ("dispatch_script", r"dispatch-job\.sh", orchestrator.dispatch_script),
        ("fix_script", r"run-fix\.sh", orchestrator.fix_script),
        ("namespace", label, orchestrator.namespace),
        ("deployment", "deploy/" + label, orchestrator.deployment),
        ("container", label, orchestrator.container),
    ):
        if not re.fullmatch(pattern, value):
            raise ConfigError(f"invalid orchestrator.{key}")
    if not orchestrator.repos or any(not re.fullmatch(REPO, repo) for repo in orchestrator.repos):
        raise ConfigError("orchestrator requires a nonempty allowlist of valid repositories")
    if not orchestrator.runner_models or any(
        not re.fullmatch(RUNNER, runner) or len(model) > 256 or not re.fullmatch(MODEL, model)
        for runner, model in orchestrator.runner_models
    ):
        raise ConfigError("orchestrator requires a nonempty allowlist of runner/model pairs")


def load_config(path: Path, env: dict[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    with path.open("rb") as fh:
        data = tomllib.load(fh)

    s, a, au, t = (_section(data, n) for n in ("server", "auth", "audit", "tools"))
    for secret_key in SECRET_ENV:
        if secret_key in a:
            raise ConfigError(f"auth.{secret_key} must come from the environment, not the file")

    server = ServerConfig(
        host=_str(s.get("host", "127.0.0.1"), "server.host"),
        allow_pod_bind=_bool(s.get("allow_pod_bind", False), "server.allow_pod_bind"),
        port=_int(s.get("port", 8795), "server.port"),
        public_url=_str(s.get("public_url", ""), "server.public_url").rstrip("/"),
        state_dir=_path(s.get("state_dir", str(LEGACY_STATE_DIR)), "server.state_dir"),
    )
    auth = AuthConfig(
        oidc_config_url=_str(a.get("oidc_config_url", ""), "auth.oidc_config_url"),
        client_id=_str(a.get("client_id", ""), "auth.client_id"),
        required_group=_str(a.get("required_group", "mcp-operators"), "auth.required_group"),
        exec_group=_str(a.get("exec_group", "mcp-exec"), "auth.exec_group"),
        workspace_group=_str(a.get("workspace_group", "mcp-workspace"), "auth.workspace_group"),
        developer_group=_str(a.get("developer_group", "mcp-developers"), "auth.developer_group"),
        breakglass_group=_str(a.get("breakglass_group", "mcp-breakglass"), "auth.breakglass_group"),
        groups_claim=_str(a.get("groups_claim", "groups"), "auth.groups_claim"),
        allowed_client_redirect_uris=_string_list(
            a.get("allowed_client_redirect_uris", DEFAULT_ALLOWED_CLIENT_REDIRECTS),
            "auth.allowed_client_redirect_uris",
        ),
        client_secret=_secret_from_env(env, "client_secret"),
        jwt_signing_key=_secret_from_env(env, "jwt_signing_key"),
    )
    audit = AuditConfig(path=_path(au.get("path", str(LEGACY_AUDIT_PATH)), "audit.path"))
    tools = ToolsConfig(
        orchestrator=_parse_orchestrator(t),
        exec_enabled=_bool(t.get("exec_enabled", False), "tools.exec_enabled"),
        workspace_enabled=_bool(t.get("workspace_enabled", False), "tools.workspace_enabled"),
        developer_enabled=_bool(t.get("developer_enabled", False), "tools.developer_enabled"),
        developer_isolation_verified=_bool(
            t.get("developer_isolation_verified", False), "tools.developer_isolation_verified"
        ),
        breakglass_enabled=_bool(t.get("breakglass_enabled", False), "tools.breakglass_enabled"),
        breakglass_max_ttl_seconds=_int(
            t.get("breakglass_max_ttl_seconds", 900), "tools.breakglass_max_ttl_seconds"
        ),
        scratch_dir=_path(
            t.get("scratch_dir", str(LEGACY_STATE_DIR / "scratch")), "tools.scratch_dir"
        ),
        timeout_seconds=_float(t.get("timeout_seconds", 30.0), "tools.timeout_seconds"),
        max_output_bytes=_int(t.get("max_output_bytes", 64 * 1024), "tools.max_output_bytes"),
    )
    # check-config validates the opt-in before any server startup.
    validate_k8s_api_url(env.get("KULE_K8S_API_URL", ""))
    workspace_api = validate_k8s_api_url(
        env.get("KULE_WORKSPACE_API_URL", ""), "KULE_WORKSPACE_API_URL"
    )
    if tools.workspace_enabled:
        if not workspace_api:
            raise ConfigError("KULE_WORKSPACE_API_URL is required when workspace_enabled is true")
        if not env.get("KULE_WORKSPACE_POD") or not env.get("KULE_WORKSPACE_APPROVED_POD"):
            raise ConfigError("workspace requires pinned and approved Pod names")
        if env["KULE_WORKSPACE_POD"] != env["KULE_WORKSPACE_APPROVED_POD"]:
            raise ConfigError("KULE_WORKSPACE_POD differs from approved Pod")
    hosts = _parse_hosts(data)
    cfg = Config(server=server, auth=auth, audit=audit, tools=tools, hosts=hosts)
    validate(cfg)
    validate_single_host_integrations(cfg, env)
    return cfg


def validate(cfg: Config) -> None:
    validate_orchestrator(cfg)
    try:
        HostRegistry(cfg.hosts)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    for host in cfg.hosts:
        if host.policy.exec_enabled and not host.policy.exec_groups:
            raise ConfigError(
                f"host '{host.host_id}': policy.exec_enabled = true "
                "requires non-empty policy.exec_groups"
            )
    if cfg.tools.developer_enabled and not cfg.tools.workspace_enabled:
        raise ConfigError("developer_enabled requires workspace_enabled")
    if cfg.tools.developer_isolation_verified and not cfg.tools.developer_enabled:
        raise ConfigError("developer_isolation_verified requires developer_enabled")
    if not 60 <= cfg.tools.breakglass_max_ttl_seconds <= 3600:
        raise ConfigError("tools.breakglass_max_ttl_seconds must be between 60 and 3600")
    if not 1 <= cfg.server.port <= 65535:
        raise ConfigError("server.port must be between 1 and 65535")
    if cfg.server.host not in ("127.0.0.1", "::1", "localhost"):
        # Pod networking needs all interfaces; only with the explicit opt-in.
        if not (cfg.server.host == "0.0.0.0" and cfg.server.allow_pod_bind):  # noqa: S104  # noqa: S104
            raise ConfigError("server.host must be loopback unless allow_pod_bind is true")
    if not cfg.server.public_url.startswith("https://"):
        raise ConfigError("server.public_url must be an https:// URL")
    if not cfg.auth.oidc_config_url.startswith("https://"):
        raise ConfigError("auth.oidc_config_url must be an https:// URL")
    if not cfg.auth.client_id:
        raise ConfigError("auth.client_id is required")
    if not cfg.auth.client_secret:
        raise ConfigError(f"{SECRET_ENV['client_secret']} is not set")
    if len(cfg.auth.jwt_signing_key) < 32:
        raise ConfigError(f"{SECRET_ENV['jwt_signing_key']} must be at least 32 characters")
    if not cfg.auth.groups_claim:
        raise ConfigError("auth.groups_claim must not be empty")
    core_groups = (
        cfg.auth.required_group,
        cfg.auth.exec_group,
        cfg.auth.workspace_group,
        cfg.auth.developer_group,
    )
    groups = (*core_groups, cfg.auth.breakglass_group)
    if any(not group for group in groups):
        raise ConfigError("auth role groups must not be empty")
    if len(set(core_groups)) != 4:
        raise ConfigError("auth required, exec, workspace and developer groups must differ")
    # A legacy config can reuse the default break-glass group name for another
    # role. That is harmless while break-glass is disabled, but must not make an
    # existing deployment fail config validation after upgrade.
    if cfg.tools.breakglass_enabled and cfg.auth.breakglass_group in core_groups:
        raise ConfigError("auth breakglass group must differ while breakglass is enabled")
    if not cfg.auth.allowed_client_redirect_uris:
        raise ConfigError("auth.allowed_client_redirect_uris must not be empty")
    if not 1 <= cfg.tools.timeout_seconds <= 110:
        raise ConfigError("tools.timeout_seconds must be between 1 and 110")
    if not 1024 <= cfg.tools.max_output_bytes <= 1024 * 1024:
        raise ConfigError("tools.max_output_bytes must be between 1024 and 1048576")
