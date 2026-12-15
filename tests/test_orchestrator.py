from __future__ import annotations

import base64
import hashlib
import json
import shlex
import subprocess
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from kule.authz import EXEC, ORCHESTRATE, Caller, Policy
from kule.config import ConfigError, OrchestratorConfig, validate_orchestrator
from kule.server import build_server
from kule.tools import host_exec, orchestrator

DISPATCH = {
    "job_id": "job-95",
    "issue": "95",
    "runner": "opencode",
    "model": "provider/model",
    "repo": "yesvus/example",
}
FIX = {"job_id": "job-95", "name": "round-1", "runner": "opencode", "model": "provider/model"}
GHO = {"verb": "comment", "repo": "yesvus/example", "number": "95"}


@pytest.fixture
def cfg(make_cfg, tmp_path):
    return make_cfg(
        orchestrator=OrchestratorConfig(
            enabled=True,
            repos=("yesvus/example",),
            runner_models=(("opencode", "provider/model"), ("codex", "other-model")),
            batch_dir=str(tmp_path),
            namespace="batch",
            deployment="deploy/workspace",
            container="runner",
        )
    )


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("job_id", "x;id"),
        ("job_id", "aa\n"),
        ("job_id", "aa\x00"),
        ("job_id", "јob-95"),
        ("job_id", "../a"),
        ("job_id", "x/y"),
        ("job_id", "a a"),
        ("issue", "1\n2"),
        ("runner", "opencode;id"),
        ("runner", "other"),
        ("repo", "yesvus/elsewhere"),
        ("repo", "yesvus/example/extra"),
        ("repo", "yesvus/../example"),
        ("repo", "yesvus/exаmple"),
        ("model", "other-model"),
        ("model", "provider/../model"),
        ("model", "provider/model\n"),
    ],
)
def test_dispatch_rejects_invalid_args(cfg, key, value):
    with pytest.raises(ValueError):
        orchestrator.validated_args("kovan_dispatch", {**DISPATCH, key: value}, cfg)


@pytest.mark.parametrize("name", ["../a", "a/b", "a b", "a;id", "a\n", "а", "a\x00"])
def test_fix_rejects_invalid_name(cfg, name):
    with pytest.raises(ValueError):
        orchestrator.validated_args("kovan_fix", {**FIX, "name": name}, cfg)


@pytest.mark.parametrize(
    "verb",
    [
        "api",
        "gh api",
        "ruleset",
        "branch-protection",
        "repo-settings",
        "secret",
        "workflow-dispatch",
        "close",
        "delete",
        "visibility",
        "comment\n",
        "comment;id",
        "unassign",
        "request-review",
    ],
)
def test_write_rejects_other_verbs(cfg, verb):
    with pytest.raises(ValueError, match="verb"):
        orchestrator.validated_args("gho_write", {**GHO, "verb": verb}, cfg)


@pytest.mark.parametrize(
    ("verb", "number", "ref"),
    [
        ("merge", "95", ""),
        ("merge", "95", "a" * 39),
        ("merge", "95", "g" * 40),
        ("label-add", "95", "APPROVED "),
        ("label-add", "95", "approved"),
        ("label-add", "95", "risk:unknown"),
        ("label-add", "95", "Risk: unknown"),
        ("label-remove", "95", "../label"),
        ("review-reply", "95", "1;id"),
        ("resolve-thread", "", "PRRT_short"),
        ("resolve-thread", "", "PRRT_invalid+node"),
        ("assign", "95", "-arg"),
        ("issue-create", "", "example\nsecond"),
    ],
)
def test_write_rejects_invalid_refs(cfg, verb, number, ref):
    with pytest.raises(ValueError):
        orchestrator.validated_args(
            "gho_write", {**GHO, "verb": verb, "number": number, "ref": ref}, cfg
        )


@pytest.mark.parametrize("value", ["a" * 65537, "é" * 32769, "a\x00b", "\ud800"])
def test_stdin_validation(value):
    with pytest.raises(ValueError):
        orchestrator._stdin(value)
    assert len(orchestrator._stdin("é" * 32768)) == 65536


def test_capabilities_are_independent():
    policy = Policy("users", "exec", True, orchestrate_enabled=True, orchestrate_group="orch")
    shell = Caller("shell", "shell", frozenset({"users", "exec"}))
    orchestrator_only = Caller("orch", "orch", frozenset({"orch"}))
    assert policy.allows(shell, {EXEC})[0]
    assert not policy.allows(shell, {ORCHESTRATE})[0]
    assert policy.allows(orchestrator_only, {ORCHESTRATE})[0]
    assert not policy.allows(orchestrator_only, {EXEC})[0]
    assert not replace(policy, orchestrate_enabled=False).allows(orchestrator_only, {ORCHESTRATE})[
        0
    ]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("group", "ops-exec"),
        ("batch_dir", "/jobs/../x"),
        ("deployment", "deploy/test;id"),
        ("fix_script", "../run-fix.sh"),
        ("namespace", "bad\n"),
        ("container", "--evil"),
        ("repos", ("yesvus/a/extra",)),
        ("runner_models", (("x", "a;id"),)),
    ],
)
def test_enabled_config_fails_closed(cfg, key, value):
    config = replace(cfg.tools.orchestrator, **{key: value})
    with pytest.raises(ConfigError):
        validate_orchestrator(replace(cfg, tools=replace(cfg.tools, orchestrator=config)))


async def test_mcp_stdin_argv_audit_and_denial(cfg, claims, monkeypatch):
    monkeypatch.setenv("KULE_HOST_EXEC_TARGET", "user@host.example")
    monkeypatch.setattr(host_exec, "_KEY", SimpleNamespace(is_file=lambda: True))
    monkeypatch.setattr(host_exec, "_KNOWN_HOSTS", SimpleNamespace(is_file=lambda: True))
    monkeypatch.setattr(host_exec, "Path", lambda _: SimpleNamespace(is_file=lambda: True))
    run = AsyncMock(
        side_effect=[
            {"returncode": 124, "timed_out": True, "timeout_seconds": 20, "truncated": False},
            {"returncode": 0, "output": ""},
            {"returncode": 0, "output": ""},
        ]
    )
    monkeypatch.setattr(host_exec, "_run", run)
    mcp = build_server(cfg, claims_getter=claims)
    payload = "$(printf canary)\n\n"
    claims.value = {"sub": "shell", "groups": ["ops", "ops-exec"]}
    async with Client(mcp) as client:
        assert not {tool.name for tool in await client.list_tools()} & orchestrator.PAYLOADS.keys()
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("gho_write", {**GHO, "body": payload})
    run.assert_not_called()
    claims.value = {"sub": "orchestrator", "groups": ["mcp-orchestrate"]}
    off = replace(cfg, tools=replace(cfg.tools, orchestrator=OrchestratorConfig()))
    async with Client(build_server(off, claims_getter=claims)) as client:
        assert not {tool.name for tool in await client.list_tools()} & orchestrator.PAYLOADS.keys()
    async with Client(mcp) as client:
        for tool, args in (
            ("kovan_dispatch", DISPATCH),
            ("kovan_fix", FIX),
            ("gho_write", GHO),
        ):
            await client.call_tool(tool, {**args, orchestrator.PAYLOADS[tool]: payload})
        with pytest.raises(ToolError):
            await client.call_tool("kovan_dispatch", {**DISPATCH, "scope": "x" * 65537})
        with pytest.raises(ToolError):
            await client.call_tool("gho_write", {**GHO, "verb": "merge", "ref": "secret-canary"})

    batch = cfg.tools.orchestrator.batch_dir
    prefix = ["kubectl", "-n", "batch", "exec", "-i", "deploy/workspace", "-c", "runner", "--"]
    expected = [
        prefix
        + [
            "env",
            f"KOVAN_BATCH_DIR={batch}",
            f"{batch}/dispatch-job.sh",
            "job-95",
            "95",
            "opencode",
            "provider/model",
            "--repo",
            "yesvus/example",
        ],
        prefix
        + [
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            orchestrator.FIX,
            "fix",
            batch,
            "run-fix.sh",
            "job-95",
            "round-1",
            "opencode",
            "provider/model",
            "yesvus/example",
        ],
        ["gh-orchestrator", "comment", "yesvus/example", "95"],
    ]
    assert run.call_count == len(expected)
    for call, argv in zip(run.call_args_list, expected, strict=True):
        assert call.args == (base64.b64encode(payload.encode()), 20, 4096)
        script = call.kwargs["remote_script"]
        assert script == "set -o pipefail\nbase64 --decode | " + shlex.join(argv)
        assert payload not in host_exec._argv(20, script)[-1]
    audit = cfg.audit.path.read_text()
    assert "canary" not in audit
    records = [json.loads(line) for line in audit.splitlines()]
    timeouts = [row for row in records if row["event"] == "timeout"]
    assert [(row["tool"], row["timeout_seconds"]) for row in timeouts] == [("kovan_dispatch", 20)]
    calls = [record["args"] for record in records if record["event"] == "call"]
    assert calls[0]["repo"] == "yesvus/example"
    assert calls[0]["stdin_bytes"] == len(payload)
    assert calls[0]["stdin_sha256"] == hashlib.sha256(payload.encode()).hexdigest()


@pytest.mark.parametrize(
    ("verb", "number", "ref", "trailing"),
    [
        ("merge", "95", "a" * 40, ["95", "a" * 40]),
        ("resolve-thread", "", "PRRT_1234567890", ["PRRT_1234567890"]),
        ("issue-create", "", "A title", ["A title"]),
        ("label-add", "95", "risk:critical", ["95", "risk:critical"]),
    ],
)
def test_write_passes_exact_args(cfg, verb, number, ref, trailing):
    args = orchestrator.validated_args(
        "gho_write", {**GHO, "verb": verb, "number": number, "ref": ref}, cfg
    )
    command = orchestrator._script("gho_write", args, cfg).partition("| ")[2]
    assert shlex.split(command) == ["gh-orchestrator", verb, "yesvus/example", *trailing]


def test_fix_checks_worktree_and_preserves_existing_spec(cfg, tmp_path):
    job = tmp_path / "job-95"
    wt = job / "wt"
    wt.mkdir(parents=True)
    (job / "repo").write_text("yesvus/example\n")
    helper = tmp_path / "run-fix.sh"
    helper.write_text("#!/bin/bash\nexit 0\n")
    helper.chmod(0o700)
    subprocess.run(["git", "init", "-q", str(wt)], check=True)
    argv = ["bash", "-c", orchestrator.FIX, "fix", str(tmp_path), "run-fix.sh", *FIX.values()]
    # The shell helper takes job, name, runner, model and its repo allowlist.
    argv.append("yesvus/example")
    spec = job / "round-1.md"
    dirty = wt / "untracked"
    dirty.touch()
    assert subprocess.run(argv, input=b"first").returncode != 0
    assert not spec.exists()
    dirty.unlink()
    subprocess.run(argv, input=b"first\n\n", check=True)
    assert spec.read_bytes() == b"first\n\n"
    assert subprocess.run(argv, input=b"second").returncode != 0
    assert spec.read_bytes() == b"first\n\n"
