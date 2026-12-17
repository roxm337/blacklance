"""gRPC reflection probe — observation, not a finding.

`grpcurl list` against a server with reflection enabled exposes its own
service/method surface. The action records that surface (bounded list +
describe) and never invokes an RPC or claims a vulnerability.
"""

from actions.registry import action, ActionContext, ActionResult
from tools.external import grpcurl_reflect


@action(
    id="api.grpc.reflect",
    risk="SAFE",
    detectability="low",
    requires=["url"],
    produces="GRPCReflection",
    idempotent=True,
    timeout=120,
    description=(
        "Enumerate gRPC services and methods via server reflection "
        "(grpcurl list/describe). Observation only: reflection enabled "
        "exposes the API surface; no RPC is invoked."
    ),
    category="api",
)
async def grpc_reflect(ctx: ActionContext) -> ActionResult:
    target = str(ctx.params.get("target") or ctx.params.get("url")
                 or ctx.target or "").strip()
    if not target:
        return ActionResult(False, error="target is required")
    try:
        max_time = max(1, int(ctx.params.get("max_time", 10) or 10))
        max_services = max(1, int(ctx.params.get("max_services", 5) or 5))
    except (TypeError, ValueError):
        max_time, max_services = 10, 5
    try:
        result = await grpcurl_reflect(
            target, timeout=max(30, max_time * (max_services + 1)),
            max_time=max_time, max_services=max_services)
    except Exception as exc:  # noqa: BLE001 - tool failure is a result
        return ActionResult(False, error=f"grpcurl failed: {exc}")
    if not result.get("available"):
        return ActionResult(False, error=result.get("error") or "grpcurl unavailable")
    services = result.get("services") or []
    if not services:
        detail = str(result.get("stderr") or "").strip()
        return ActionResult(
            False, confidence="TENTATIVE",
            error=("gRPC reflection returned no services"
                   + (f": {detail[:200]}" if detail else "")))
    methods = result.get("methods") or {}
    return ActionResult(
        True, confidence="FIRM",
        data={
            "target": target,
            "authority": result.get("authority", ""),
            "plaintext": bool(result.get("plaintext")),
            "services": services[:20],
            "service_count": result.get("service_count", len(services)),
            "methods": methods,
            "method_count": result.get("method_count", 0),
        },
        evidence={
            "grpc_reflection": True,
            "target": target,
            "services": services[:20],
            "methods": methods,
            "describe": {
                str(k): str(v)[:400]
                for k, v in (result.get("describe") or {}).items()
            },
        },
    )
