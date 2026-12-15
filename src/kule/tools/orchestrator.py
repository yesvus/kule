"""Fixed batch and GitHub operations over the bounded host transport."""

from __future__ import annotations

import base64
import re
from shlex import join
from typing import TYPE_CHECKING

from ..authz import ORCHESTRATE
from ..config import MODEL, REPO, RUNNER, Config, validate_orchestrator
from . import host_exec

if TYPE_CHECKING:
    from fastmcp import FastMCP

MAX_STDIN = 65536
PAYLOADS = {"kovan_dispatch": "scope", "kovan_fix": "spec", "gho_write": "body"}
JOB = r"[a-z0-9][a-z0-9-]{1,30}"
NAME = r"[a-z0-9][a-z0-9-]{0,30}"
NUMBER = r"[1-9][0-9]{0,15}"
REFS = {
    "comment": "",
    "pr-body": "",
    "review-reply": NUMBER,
    "resolve-thread": r"PRRT_[A-Za-z0-9_-]{10,64}",
    "label-add": r"[A-Za-z0-9][A-Za-z0-9 _:-]{0,49}",
    "label-remove": r"[A-Za-z0-9][A-Za-z0-9 _:-]{0,49}",
    "assign": r"[A-Za-z0-9][A-Za-z0-9-]{0,38}",
    "merge": r"[0-9a-fA-F]{40}",
    "issue-create": r"[A-Za-z0-9][A-Za-z0-9 .,_:-]{0,255}",
}
RISK_LABELS = {"risk:low", "risk:medium", "risk:high", "risk:critical"}
FIX = r"""set -eu
batch=$1 helper=$2 job=$3 name=$4 runner=$5 model=$6
shift 6
cd -- "$batch"
job_repo=$(cat -- "$job/repo")
for repo in "$@"; do
    if [[ "$job_repo" == "$repo" ]]; then break; fi
    repo=
done
[[ -n ${repo:-} ]] || exit 1
[[ "$(pwd -P)/$job/wt" == "$(realpath -e -- "$job/wt")" ]] || exit 1
top=$(git -C "$job/wt" rev-parse --show-toplevel)
[[ "$top" == "$(pwd -P)/$job/wt" ]] || exit 1
status=$(git --no-optional-locks -c core.fsmonitor=false -C "$job/wt" \
    status --porcelain --untracked-files=normal)
[[ -z "$status" ]] || exit 1
spec="$job/$name.md"
[[ ! -e "$spec" && ! -L "$spec" ]] || exit 1
[[ -x "$batch/$helper" ]]
command -v setsid nohup >/dev/null
tmp=$(mktemp -- "$job/.fix-spec.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp"
ln -T -- "$tmp" "$spec"
KOVAN_BATCH_DIR="$batch" setsid nohup "$batch/$helper" "$job" "$name" "$runner" "$model" \
    --repo "$repo" </dev/null >/dev/null 2>&1 &
"""


def _validate(pattern: str, value: object, key: str) -> str:
    if not isinstance(value, str) or len(value) > 256 or re.fullmatch(pattern, value) is None:
        raise ValueError(f"invalid {key}")
    return value


def validated_args(tool: str, args: dict, cfg: Config) -> dict[str, str]:
    settings = cfg.tools.orchestrator
    if tool != "gho_write":
        runner = _validate(RUNNER, args.get("runner"), "runner")
        model = _validate(MODEL, args.get("model"), "model")
        if (runner, model) not in settings.runner_models:
            raise ValueError("runner and model pair is not allowed")
        result = {
            "job_id": _validate(JOB, args.get("job_id"), "job_id"),
            "runner": runner,
            "model": model,
        }
        if tool == "kovan_fix":
            return {**result, "name": _validate(NAME, args.get("name"), "name")}
        return {
            **result,
            "issue": _validate(NUMBER, args.get("issue"), "issue"),
            "repo": _repo(args, cfg),
        }

    verb = args.get("verb")
    if not isinstance(verb, str) or verb not in REFS:
        raise ValueError("invalid verb")
    ref = _validate(REFS[verb], args.get("ref", ""), "ref")
    label = ref.rstrip().lower()
    if verb == "label-add" and (
        label == "approved" or (label.startswith("risk:") and label not in RISK_LABELS)
    ):
        raise ValueError("label is not allowed")
    number = _validate(
        "" if verb in {"resolve-thread", "issue-create"} else NUMBER,
        args.get("number", ""),
        "number",
    )
    return {"verb": verb, "repo": _repo(args, cfg), "number": number, "ref": ref}


def _repo(args: dict, cfg: Config) -> str:
    repo = _validate(REPO, args.get("repo"), "repo")
    if repo not in cfg.tools.orchestrator.repos:
        raise ValueError("repo is not allowed")
    return repo


def _stdin(value: str) -> bytes:
    if len(value) > MAX_STDIN or "\x00" in value:
        raise ValueError("invalid stdin size or encoding")
    try:
        raw = value.encode("utf-8")
    except UnicodeError:
        raise ValueError("stdin must be UTF-8") from None
    if len(raw) > MAX_STDIN:
        raise ValueError("stdin exceeds 65536 bytes")
    return raw


def _script(tool: str, args: dict[str, str], cfg: Config) -> str:
    settings = cfg.tools.orchestrator
    if tool == "gho_write":
        return "set -o pipefail\nbase64 --decode | " + join(
            ["gh-orchestrator", *(args[k] for k in ("verb", "repo", "number", "ref") if args[k])]
        )
    batch = settings.batch_dir
    prefix = [
        "kubectl",
        "-n",
        settings.namespace,
        "exec",
        "-i",
        settings.deployment,
        "-c",
        settings.container,
        "--",
    ]
    if tool == "kovan_dispatch":
        command = [
            "env",
            "KOVAN_BATCH_DIR=" + batch,
            batch + "/" + settings.dispatch_script,
            *(args[k] for k in ("job_id", "issue", "runner", "model")),
            "--repo",
            args["repo"],
        ]
    else:
        command = [
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            FIX,
            "fix",
            batch,
            settings.fix_script,
            *(args[k] for k in ("job_id", "name", "runner", "model")),
            *settings.repos,
        ]
    return "set -o pipefail\nbase64 --decode | " + join(prefix + command)


def register(mcp: FastMCP, cfg: Config) -> None:
    if not cfg.tools.orchestrator.enabled:
        return
    validate_orchestrator(cfg)
    host_exec._configured_target()
    host_exec._check_ssh_prerequisites()

    async def run(tool: str, args: dict) -> dict:
        validated = validated_args(tool, args, cfg)
        raw = _stdin(args[PAYLOADS[tool]])
        cap = min(4096, max(128, cfg.tools.max_output_bytes // 16))
        return await host_exec._run(
            base64.b64encode(raw),
            host_exec._effective_timeout_seconds(cfg),
            cap,
            remote_script=_script(tool, validated, cfg),
        )

    annotations = {"readOnlyHint": False, "destructiveHint": True}

    @mcp.tool(tags={ORCHESTRATE}, annotations=annotations)
    async def kovan_dispatch(
        job_id: str, issue: str, runner: str, model: str, repo: str, scope: str
    ) -> dict:
        """Dispatch a batch job. The dispatch helper detaches the worker."""
        return await run("kovan_dispatch", locals())

    @mcp.tool(tags={ORCHESTRATE}, annotations=annotations)
    async def kovan_fix(job_id: str, name: str, runner: str, model: str, spec: str) -> dict:
        """Start a detached fix on a clean batch worktree with a new spec."""
        return await run("kovan_fix", locals())

    @mcp.tool(tags={ORCHESTRATE}, annotations=annotations)
    async def gho_write(
        verb: str, repo: str, number: str = "", ref: str = "", body: str = ""
    ) -> dict:
        """Run an allowed GitHub write. Omit unused number and ref fields."""
        return await run("gho_write", locals())
