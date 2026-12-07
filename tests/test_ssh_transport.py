"""Tests for SshHostTransport, multi-host MCP tools, macOS portability, and audit integrity."""

from __future__ import annotations

import json
import stat
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from helpers import OPERATOR, OUTSIDER

from kule.audit import verify as verify_audit
from kule.hosts import HostConfig, HostPlatform, HostPolicy, HostTransportType, SshTargetConfig
from kule.server import build_server
from kule.ssh_transport import SshHostTransport, _remote_exec_command
from kule.tools.hosts import _bounded_exec_timeout
from kule.transport import (
    ExecResult,
    HostKeyVerificationError,
    HostStatus,
    HostTransport,
    HostUnreachableError,
    TransportConfigError,
)


def _make_ssh_files(tmp_path: Path, name: str) -> tuple[Path, Path]:
    key = tmp_path / f"{name}_id_ed25519"
    known = tmp_path / f"{name}_known_hosts"
    key.write_text("DUMMY-KEY")
    known.write_text("192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n")
    return key, known


def _make_host(
    tmp_path: Path,
    host_id: str,
    *,
    platform: HostPlatform = HostPlatform.LINUX,
    host: str = "192.0.2.10",
    user: str = "kule",
    port: int = 22,
    read_groups: frozenset[str] = frozenset({"ops"}),
    exec_groups: frozenset[str] = frozenset({"ops-exec"}),
    exec_enabled: bool = False,
    description: str = "",
) -> HostConfig:
    key, known = _make_ssh_files(tmp_path, host_id)
    return HostConfig(
        host_id=host_id,
        transport=HostTransportType.SSH,
        platform=platform,
        ssh=SshTargetConfig(
            host=host,
            user=user,
            key_path=key,
            known_hosts_path=known,
            port=port,
        ),
        policy=HostPolicy(
            read_groups=read_groups,
            exec_groups=exec_groups,
            exec_enabled=exec_enabled,
        ),
        description=description,
    )


def _make_fake_ssh(tmp_path: Path, body: str) -> str:
    """Create a tiny executable Python script acting as a fake /usr/bin/ssh."""
    script = tmp_path / "fake_ssh.py"
    script.write_text(f"#!{sys.executable}\n{body}\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def _read_audit(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Unit tests: SshHostTransport contract, hardened argv, macOS portability
# ---------------------------------------------------------------------------


def test_ssh_transport_implements_protocol():
    transport = SshHostTransport()
    assert isinstance(transport, HostTransport)
    assert transport.transport_name == "ssh"


def test_ssh_argv_is_hardened_and_portable(tmp_path: Path):
    host = _make_host(
        tmp_path,
        "server-1",
        platform=HostPlatform.MACOS,
        host="server-1.internal",
        user="operator",
        port=2222,
    )
    transport = SshHostTransport(ssh_bin="/usr/bin/ssh")
    argv = transport.build_argv(host, "/bin/bash --noprofile --norc -s")

    assert argv[0] == "/usr/bin/ssh"
    assert "-F" in argv and argv[argv.index("-F") + 1] == "/dev/null"
    assert "-T" in argv
    assert "-p" in argv and argv[argv.index("-p") + 1] == "2222"
    assert "BatchMode=yes" in argv
    assert "IdentitiesOnly=yes" in argv
    assert "IdentityAgent=none" in argv
    assert "StrictHostKeyChecking=yes" in argv
    assert f"UserKnownHostsFile={host.ssh.known_hosts_path}" in argv
    assert "GlobalKnownHostsFile=/dev/null" in argv
    assert "ClearAllForwardings=yes" in argv
    assert "ServerAliveInterval=5" in argv
    assert "ServerAliveCountMax=1" in argv
    assert "-i" in argv and argv[argv.index("-i") + 1] == str(host.ssh.key_path)
    assert argv[-3] == "--"
    assert argv[-2] == "operator@server-1.internal"
    assert argv[-1] == "/bin/bash --noprofile --norc -s"
    assert "/usr/bin/timeout" not in " ".join(argv)


async def test_ssh_missing_prereqs_fail_closed_without_leaking_paths(tmp_path: Path):
    host = _make_host(tmp_path, "server-2")
    fake_ssh = _make_fake_ssh(tmp_path, "import sys; sys.exit(0)")
    transport = SshHostTransport(ssh_bin=fake_ssh)

    host.ssh.key_path.unlink()
    with pytest.raises(TransportConfigError) as exc_key:
        await transport.status(host, timeout_seconds=5)
    assert str(host.ssh.key_path) not in str(exc_key.value)

    host.ssh.key_path.write_text("RESTORED")
    host.ssh.known_hosts_path.unlink()
    with pytest.raises(TransportConfigError) as exc_kh:
        await transport.status(host, timeout_seconds=5)
    assert str(host.ssh.known_hosts_path) not in str(exc_kh.value)

    missing_bin = SshHostTransport(ssh_bin=str(tmp_path / "does-not-exist-ssh"))
    host.ssh.known_hosts_path.write_text("RESTORED")
    with pytest.raises(TransportConfigError):
        await missing_bin.status(host, timeout_seconds=5)


async def test_ssh_macos_status_and_exec_no_gnu_timeout(tmp_path: Path):
    """macOS ARM64 (server-1) works without /usr/bin/timeout on the remote host."""
    server_1 = _make_host(
        tmp_path,
        "server-1",
        platform=HostPlatform.MACOS,
        host="server-1.local",
        user="macops",
        exec_enabled=True,
    )
    fake_ssh = _make_fake_ssh(
        tmp_path,
        """
import sys
cmd = sys.argv[-1]
assert "/usr/bin/timeout" not in cmd, f"unexpected GNU timeout in {cmd}"
if cmd == "uname -srm":
    sys.stdout.write("Darwin 24.1.0 arm64\\n")
    sys.exit(0)
if "/bin/bash --noprofile --norc -s" in cmd:
    assert "command -v timeout" in cmd
    assert "kill -TERM" in cmd
    script = sys.stdin.read()
    assert "echo hello-server-1" in script
    sys.stdout.write("hello-server-1 token=ghp_1234567890123456789012345\\n")
    sys.exit(0)
sys.exit(1)
""",
    )
    transport = SshHostTransport(ssh_bin=fake_ssh)

    st = await transport.status(server_1, timeout_seconds=5)
    assert st.host_id == "server-1"
    assert st.transport == "ssh"
    assert st.platform is HostPlatform.MACOS
    assert st.reachable is True
    assert st.os_info == "Darwin 24.1.0 arm64"

    res = await transport.exec_script(
        server_1, "echo hello-server-1", timeout_seconds=5, max_output_bytes=1024
    )
    assert res.host_id == "server-1"
    assert res.transport == "ssh"
    assert res.returncode == 0
    assert res.timed_out is False
    assert "hello-server-1" in res.output
    assert "ghp_1234567890123456789012345" not in res.output
    assert "[REDACTED]" in res.output


async def test_ssh_kule_side_timeout_kills_hung_process(tmp_path: Path):
    server_1 = _make_host(tmp_path, "server-1", platform=HostPlatform.MACOS, exec_enabled=True)
    fake_ssh = _make_fake_ssh(
        tmp_path,
        """
import time
time.sleep(30)
""",
    )
    transport = SshHostTransport(ssh_bin=fake_ssh)
    res = await transport.exec_script(
        server_1, "sleep 30", timeout_seconds=0.3, max_output_bytes=1024
    )
    assert res.timed_out is True
    assert res.returncode is None
    assert res.error is not None and "timed out" in res.error

    with pytest.raises(HostUnreachableError, match="timed out"):
        await transport.status(server_1, timeout_seconds=0.3)


async def test_ssh_host_key_mismatch_and_offline_fail_closed(tmp_path: Path):
    host = _make_host(tmp_path, "server-2")

    mismatch_ssh = _make_fake_ssh(
        tmp_path,
        """
import sys
sys.stderr.write("Host key verification failed.\\n")
sys.exit(255)
""",
    )
    with pytest.raises(HostKeyVerificationError):
        await SshHostTransport(ssh_bin=mismatch_ssh).status(host, timeout_seconds=5)

    offline_ssh = _make_fake_ssh(
        tmp_path,
        f"""
import sys
msg = "ssh: connect to host 192.0.2.10 port 22: Connection refused {host.ssh.key_path}\\n"
sys.stderr.write(msg)
sys.exit(255)
""",
    )
    with pytest.raises(HostUnreachableError) as exc_offline:
        await SshHostTransport(ssh_bin=offline_ssh).status(host, timeout_seconds=5)
    assert str(host.ssh.key_path) not in str(exc_offline.value)


async def test_ssh_read_command_validation_and_truncation(tmp_path: Path):
    host = _make_host(tmp_path, "server-2")
    fake_ssh = _make_fake_ssh(
        tmp_path,
        """
import sys
sys.stdout.write("A" * 500)
sys.exit(0)
""",
    )
    transport = SshHostTransport(ssh_bin=fake_ssh)
    res = await transport.read_command(host, ["uptime"], timeout_seconds=5, max_output_bytes=64)
    assert res.returncode == 0
    assert res.truncated is True
    assert len(res.output) == 64

    with pytest.raises(ValueError):
        await transport.read_command(host, [], timeout_seconds=5, max_output_bytes=64)
    with pytest.raises(ValueError):
        await transport.read_command(
            host, ["echo", "bad\nline"], timeout_seconds=5, max_output_bytes=64
        )


# ---------------------------------------------------------------------------
# Integration tests: Multi-host MCP tools, RBAC, isolation, kill-switch, audit
# ---------------------------------------------------------------------------


class FakeMultiHostTransport:
    """In-memory HostTransport recording routed calls per host_id."""

    def __init__(self, *, fail_hosts: dict[str, Exception] | None = None) -> None:
        self.status_calls: list[str] = []
        self.exec_calls: list[tuple[str, str]] = []
        self.fail_hosts = fail_hosts or {}

    @property
    def transport_name(self) -> str:
        return "ssh"

    async def status(self, host: HostConfig, *, timeout_seconds: float) -> HostStatus:
        self.status_calls.append(host.host_id)
        if host.host_id in self.fail_hosts:
            raise self.fail_hosts[host.host_id]
        os_info = (
            "Darwin 24.1.0 arm64" if host.platform is HostPlatform.MACOS else "Linux 6.8.0 aarch64"
        )
        return HostStatus(
            host_id=host.host_id,
            transport="ssh",
            platform=host.platform,
            reachable=True,
            latency_ms=12,
            os_info=os_info,
        )

    async def read_command(
        self,
        host: HostConfig,
        command,
        *,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> ExecResult:
        return ExecResult(
            host_id=host.host_id,
            transport="ssh",
            returncode=0,
            output="ok",
        )

    async def exec_script(
        self,
        host: HostConfig,
        script: str,
        *,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> ExecResult:
        self.exec_calls.append((host.host_id, script))
        if host.host_id in self.fail_hosts:
            raise self.fail_hosts[host.host_id]
        return ExecResult(
            host_id=host.host_id,
            transport="ssh",
            returncode=0,
            output=f"ran on {host.host_id} secret=Bearer supersecrettoken12345",
            truncated=False,
            duration_ms=25,
        )


def _two_host_cfg(make_cfg, tmp_path: Path, *, global_exec: bool = False, **tools):
    server_2 = _make_host(
        tmp_path,
        "server-2",
        platform=HostPlatform.LINUX,
        host="192.0.2.10",
        user="server-2-ops",
        read_groups=frozenset({"ops"}),
        exec_groups=frozenset({"ops-exec"}),
        exec_enabled=True,
        description="Primary Linux node",
    )
    server_1 = _make_host(
        tmp_path,
        "server-1",
        platform=HostPlatform.MACOS,
        host="192.0.2.20",
        user="server-1-ops",
        read_groups=frozenset({"ops"}),
        exec_groups=frozenset({"ops-exec"}),
        exec_enabled=False,
        description="macOS ARM64 workstation",
    )
    secret_box = _make_host(
        tmp_path,
        "secret-box",
        platform=HostPlatform.LINUX,
        host="192.0.2.99",
        user="root-ops",
        read_groups=frozenset({"other-team"}),
        exec_groups=frozenset({"other-exec"}),
        exec_enabled=True,
        description="Restricted host",
    )
    base = make_cfg(exec_enabled=global_exec, **tools)
    return replace(base, hosts=(server_2, server_1, secret_box))


async def test_host_list_returns_only_authorized_hosts_and_no_secrets(
    make_cfg, claims, tmp_path: Path
):
    cfg = _two_host_cfg(make_cfg, tmp_path, global_exec=False)
    transport = FakeMultiHostTransport()
    mcp = build_server(cfg, claims_getter=claims, host_transport=transport)

    # Outsider cannot see or call host_list.
    claims.value = OUTSIDER
    async with Client(mcp) as client:
        tool_names = {t.name for t in await client.list_tools()}
        assert "host_list" not in tool_names
        assert "host_status" not in tool_names
        with pytest.raises(ToolError):
            await client.call_tool("host_list", {})

    # Operator sees only server-2 and server-1 — never secret-box, never key paths or IPs.
    claims.value = OPERATOR
    async with Client(mcp) as client:
        res = await client.call_tool("host_list", {})
        hosts = res.data["hosts"]
        assert [h["host_id"] for h in hosts] == ["server-2", "server-1"]
        raw_json = json.dumps(hosts)
        assert "secret-box" not in raw_json
        assert "id_ed25519" not in raw_json
        assert "known_hosts" not in raw_json
        assert "192.0.2." not in raw_json
        assert "server-2-ops" not in raw_json


async def test_two_host_status_routing_and_denials(make_cfg, claims, tmp_path: Path):
    cfg = _two_host_cfg(make_cfg, tmp_path, global_exec=False)
    transport = FakeMultiHostTransport()
    mcp = build_server(cfg, claims_getter=claims, host_transport=transport)

    claims.value = OPERATOR
    async with Client(mcp) as client:
        r1 = await client.call_tool("host_status", {"host_id": "server-2"})
        assert r1.data["host_id"] == "server-2"
        assert r1.data["platform"] == "linux"
        assert r1.data["reachable"] is True
        assert "Linux" in r1.data["os_info"]

        r2 = await client.call_tool("host_status", {"host_id": "server-1"})
        assert r2.data["host_id"] == "server-1"
        assert r2.data["platform"] == "macos"
        assert r2.data["reachable"] is True
        assert "Darwin" in r2.data["os_info"]

        # Unknown host and unauthorized host are denied fail-closed.
        with pytest.raises(ToolError):
            await client.call_tool("host_status", {"host_id": "unknown-host"})
        with pytest.raises(ToolError):
            await client.call_tool("host_status", {"host_id": "secret-box"})

    assert transport.status_calls == ["server-2", "server-1"]

    records = _read_audit(cfg.audit.path)
    assert any(
        r["event"] == "result"
        and r.get("host_id") == "server-1"
        and r.get("transport") == "ssh"
        and r.get("request_id")
        for r in records
    )
    assert any(r["event"] == "denied" and r.get("host_id") == "secret-box" for r in records)
    ok, count = verify_audit(cfg.audit.path)
    assert ok and count == len(records)


async def test_host_status_fails_closed_on_offline_and_host_key_mismatch(
    make_cfg, claims, tmp_path: Path
):
    cfg = _two_host_cfg(make_cfg, tmp_path, global_exec=False)
    transport = FakeMultiHostTransport(
        fail_hosts={
            "server-2": HostKeyVerificationError(
                "SSH host key verification failed for host 'server-2'"
            ),
            "server-1": HostUnreachableError("host 'server-1' unreachable: connection refused"),
        }
    )
    mcp = build_server(cfg, claims_getter=claims, host_transport=transport)

    claims.value = OPERATOR
    async with Client(mcp) as client:
        with pytest.raises(ToolError, match="host key verification failed"):
            await client.call_tool("host_status", {"host_id": "server-2"})
        with pytest.raises(ToolError, match="unreachable"):
            await client.call_tool("host_status", {"host_id": "server-1"})

    ok, _ = verify_audit(cfg.audit.path)
    assert ok


async def test_host_exec_default_off_globally_and_per_host_isolation(
    make_cfg, claims, tmp_path: Path
):
    # 1. Global exec_enabled=False -> host_exec is not registered even when server-2 allows it.
    cfg_off = _two_host_cfg(make_cfg, tmp_path, global_exec=False)
    transport = FakeMultiHostTransport()
    mcp_off = build_server(cfg_off, claims_getter=claims, host_transport=transport)
    claims.value = {"sub": "owner", "groups": ["ops", "ops-exec"]}
    async with Client(mcp_off) as client:
        assert "host_exec" not in {t.name for t in await client.list_tools()}
        with pytest.raises(ToolError):
            await client.call_tool("host_exec", {"host_id": "server-2", "script": "id"})

    # 2. Global exec_enabled=True: server-2 has exec_enabled=True, server-1 has exec_enabled=False.
    cfg_on = _two_host_cfg(make_cfg, tmp_path, global_exec=True)
    mcp_on = build_server(cfg_on, claims_getter=claims, host_transport=transport)

    # Unauthorized callers (missing ops-exec or missing ops) are denied.
    for bad_claims in (
        OPERATOR,
        OUTSIDER,
        {"sub": "exec-only", "groups": ["ops-exec"]},
    ):
        claims.value = bad_claims
        async with Client(mcp_on) as client:
            assert "host_exec" not in {t.name for t in await client.list_tools()}
            with pytest.raises(ToolError):
                await client.call_tool("host_exec", {"host_id": "server-2", "script": "id"})

    # Authorized caller can exec on server-2, but NOT on server-1 (exec_enabled=False) or secret-box.
    claims.value = {"sub": "owner", "groups": ["ops", "ops-exec"]}
    async with Client(mcp_on) as client:
        assert "host_exec" in {t.name for t in await client.list_tools()}

        res = await client.call_tool(
            "host_exec", {"host_id": "server-2", "script": "id # private-canary-xyz"}
        )
        assert res.data["host_id"] == "server-2"
        assert res.data["transport"] == "ssh"
        assert res.data["returncode"] == 0
        assert "supersecrettoken12345" not in res.data["output"]
        assert "[REDACTED]" in res.data["output"]

        # Per-host isolation: enabled on server-2 does NOT permit server-1.
        with pytest.raises(ToolError):
            await client.call_tool("host_exec", {"host_id": "server-1", "script": "id"})
        # Wrong/unauthorized host denied.
        with pytest.raises(ToolError):
            await client.call_tool("host_exec", {"host_id": "secret-box", "script": "id"})
        # Unknown host denied.
        with pytest.raises(ToolError):
            await client.call_tool("host_exec", {"host_id": "does-not-exist", "script": "id"})
        # Invalid script inputs rejected.
        for bad_script in ("", "   ", "x" * 16385, "echo \x00"):
            with pytest.raises(ToolError):
                await client.call_tool("host_exec", {"host_id": "server-2", "script": bad_script})

    assert transport.exec_calls == [("server-2", "id # private-canary-xyz")]

    audit_raw = cfg_on.audit.path.read_text()
    assert "private-canary-xyz" not in audit_raw
    assert "script_sha256" in audit_raw
    records = _read_audit(cfg_on.audit.path)
    assert any(
        r["event"] == "result"
        and r.get("tool") == "host_exec"
        and r.get("host_id") == "server-2"
        and r.get("transport") == "ssh"
        and r.get("request_id")
        for r in records
    )
    assert any(
        r["event"] == "denied"
        and r.get("tool") == "host_exec"
        and r.get("host_id") == "server-1"
        and r.get("transport") == "ssh"
        for r in records
    )
    ok, count = verify_audit(cfg_on.audit.path)
    assert ok and count == len(records)


async def test_kill_switch_blocks_all_multi_host_tools(make_cfg, claims, tmp_path: Path):
    cfg = _two_host_cfg(make_cfg, tmp_path, global_exec=True)
    transport = FakeMultiHostTransport()
    mcp = build_server(cfg, claims_getter=claims, host_transport=transport)

    cfg.kill_switch_path.write_text("emergency stop")
    claims.value = {"sub": "owner", "groups": ["ops", "ops-exec"]}
    async with Client(mcp) as client:
        with pytest.raises(ToolError, match="kill switch"):
            await client.call_tool("host_list", {})
        with pytest.raises(ToolError, match="kill switch"):
            await client.call_tool("host_status", {"host_id": "server-2"})
        with pytest.raises(ToolError, match="kill switch"):
            await client.call_tool("host_exec", {"host_id": "server-2", "script": "id"})

    assert transport.status_calls == []
    assert transport.exec_calls == []
    records = _read_audit(cfg.audit.path)
    assert len(records) == 3
    assert all(r["event"] == "denied" and r["reason"] == "kill switch" for r in records)
    ok, count = verify_audit(cfg.audit.path)
    assert ok and count == 3


def test_single_host_v010_compatibility_when_no_hosts_configured(make_cfg, claims):
    cfg = make_cfg(exec_enabled=False)
    assert cfg.hosts == ()
    mcp = build_server(cfg, claims_getter=claims)
    # Multi-host tools are not registered when cfg.hosts is empty.
    claims.value = OPERATOR

    async def _check():
        async with Client(mcp) as client:
            names = {t.name for t in await client.list_tools()}
            assert "whoami" in names
            assert "host_list" not in names
            assert "host_status" not in names

    import asyncio

    asyncio.run(_check())


async def test_host_exec_not_registered_when_all_hosts_disable_exec(
    make_cfg, claims, tmp_path: Path
):
    server_1 = _make_host(tmp_path, "server-1", platform=HostPlatform.MACOS, exec_enabled=False)
    cfg = replace(make_cfg(exec_enabled=True), hosts=(server_1,))
    mcp = build_server(cfg, claims_getter=claims, host_transport=FakeMultiHostTransport())
    claims.value = {"sub": "owner", "groups": ["ops", "ops-exec"]}
    async with Client(mcp) as client:
        names = {t.name for t in await client.list_tools()}
        assert "host_list" in names
        assert "host_status" in names
        assert "host_exec" not in names
        with pytest.raises(ToolError):
            await client.call_tool("host_exec", {"host_id": "server-1", "script": "id"})


def test_host_exec_rejects_shared_developer_runtime(make_cfg, claims, tmp_path: Path):
    cfg = _two_host_cfg(
        make_cfg,
        tmp_path,
        global_exec=True,
        workspace_enabled=True,
        developer_enabled=True,
    )
    with pytest.raises(RuntimeError, match="developer runtime"):
        build_server(cfg, claims_getter=claims, host_transport=FakeMultiHostTransport())


async def test_host_exec_not_registered_when_exec_groups_empty(
    make_cfg, claims, monkeypatch, tmp_path: Path
):
    from kule import server as srv

    monkeypatch.setattr(srv.workspace, "register", lambda mcp, cfg: None)
    monkeypatch.setattr(srv.kubernetes, "register", lambda mcp, timeout_seconds: None)
    server_1 = _make_host(
        tmp_path,
        "server-1",
        platform=HostPlatform.MACOS,
        exec_groups=frozenset(),
        exec_enabled=True,
    )
    cfg = replace(
        make_cfg(exec_enabled=True, workspace_enabled=True, developer_enabled=True),
        hosts=(server_1,),
    )
    mcp = build_server(cfg, claims_getter=claims, host_transport=FakeMultiHostTransport())
    claims.value = {"sub": "owner", "groups": ["ops", "ops-exec"]}
    async with Client(mcp) as client:
        names = {t.name for t in await client.list_tools()}
        assert "host_list" in names
        assert "host_status" in names
        assert "host_exec" not in names


async def test_remote_exec_command_portable_watchdog_terminates_child():
    """Portable remote wrapper enforces timeout even when `timeout` binary is absent."""
    import asyncio

    cmd = _remote_exec_command(0.5)
    assert "/usr/bin/timeout" not in cmd

    proc = await asyncio.create_subprocess_shell(
        cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={"PATH": "/usr/bin:/bin"},
    )
    stdout, _ = await asyncio.wait_for(
        proc.communicate(b"echo before-sleep\nsleep 10\necho after-sleep\n"),
        timeout=5.0,
    )
    assert b"before-sleep" in stdout
    assert b"after-sleep" not in stdout
    assert proc.returncode != 0


async def test_ssh_timeout_preserves_partial_stdout_and_stderr(tmp_path: Path):
    server_1 = _make_host(tmp_path, "server-1", platform=HostPlatform.MACOS, exec_enabled=True)
    fake_ssh = _make_fake_ssh(
        tmp_path,
        """
import sys, time
sys.stdout.write("partial-out\\n")
sys.stdout.flush()
sys.stderr.write("partial-err\\n")
sys.stderr.flush()
time.sleep(30)
""",
    )
    transport = SshHostTransport(ssh_bin=fake_ssh)
    res = await transport.exec_script(
        server_1, "sleep 30", timeout_seconds=0.4, max_output_bytes=1024
    )
    assert res.timed_out is True
    assert res.returncode is None
    assert "partial-out" in res.output
    assert "partial-err" in res.output

    read_res = await transport.read_command(
        server_1, ["tail", "-f", "/dev/null"], timeout_seconds=0.4, max_output_bytes=1024
    )
    assert read_res.timed_out is True
    assert "partial-out" in read_res.output


async def test_ssh_non_executable_bin_and_subprocess_oserror_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    host = _make_host(tmp_path, "server-2")
    non_exec = tmp_path / "non_exec_ssh"
    non_exec.write_text("#!/bin/sh\nexit 0\n")
    non_exec.chmod(0o644)

    with pytest.raises(TransportConfigError, match="not executable"):
        await SshHostTransport(ssh_bin=str(non_exec)).status(host, timeout_seconds=5)

    exec_bin = _make_fake_ssh(tmp_path, "import sys; sys.exit(0)")

    async def _boom(*args, **kwargs):
        raise PermissionError("EACCES")

    monkeypatch.setattr("asyncio.create_subprocess_exec", _boom)
    with pytest.raises(TransportConfigError, match="PermissionError"):
        await SshHostTransport(ssh_bin=exec_bin).status(host, timeout_seconds=5)


async def test_ssh_exit_255_remote_script_not_misclassified(tmp_path: Path):
    host = _make_host(tmp_path, "server-2", exec_enabled=True)

    # 1. Remote script produces stdout and exits 255 -> ExecResult(returncode=255)
    script_with_stdout = _make_fake_ssh(
        tmp_path,
        """
import sys
sys.stdout.write("remote output\\n")
sys.stderr.write("ssh: not an ssh error\\n")
sys.exit(255)
""",
    )
    res1 = await SshHostTransport(ssh_bin=script_with_stdout).exec_script(
        host, "echo remote output; exit 255", timeout_seconds=5, max_output_bytes=1024
    )
    assert res1.returncode == 255
    assert "remote output" in res1.output

    # 2. Empty stdout + non-SSH stderr + exit 255 -> ExecResult(returncode=255)
    script_non_ssh_err = _make_fake_ssh(
        tmp_path,
        """
import sys
sys.stderr.write("connection refused by local app\\n")
sys.exit(255)
""",
    )
    res2 = await SshHostTransport(ssh_bin=script_non_ssh_err).exec_script(
        host, "exit 255", timeout_seconds=5, max_output_bytes=1024
    )
    assert res2.returncode == 255
    assert "connection refused by local app" in res2.output

    # 3. Empty stdout + SSH-prefixed stderr -> HostUnreachableError
    ssh_transport_err = _make_fake_ssh(
        tmp_path,
        """
import sys
sys.stderr.write("ssh: connect to host 192.0.2.10 port 22: Connection refused\\n")
sys.exit(255)
""",
    )
    with pytest.raises(HostUnreachableError):
        await SshHostTransport(ssh_bin=ssh_transport_err).exec_script(
            host, "id", timeout_seconds=5, max_output_bytes=1024
        )


def test_bounded_exec_timeout_is_monotonic():
    inputs = [0.5, 1.0, 5.0, 6.0, 9.0, 9.9, 10.0, 10.1, 30.0, 95.0, 120.0]
    outputs = [_bounded_exec_timeout(x) for x in inputs]
    assert outputs == sorted(outputs)
    assert outputs[0] == 1.0
    assert outputs[-1] == 90.0
