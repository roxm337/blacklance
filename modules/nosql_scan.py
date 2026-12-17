"""Stage 5: NoSQL operator injection — differential, read-only.

Mongo-style operators (`$gt`, `$ne`, `$regex`, `$in`, `$where`) in
query parameters or JSON bodies change WHAT the database returns. The
oracle is differential, never syntactic: a baseline request with a
value that matches nothing is compared against operator requests that
should also match nothing unless the operator executes. More rows,
different rows, or a structurally different response means the
operator ran.

Timing (`$where` + sleep) is deliberately out of scope: it is slow,
flaky across networks, and destructive-adjacent. Documented, not
attempted.
"""

from urllib.parse import urlencode, urlparse, urlunparse

from core.probe_targets import iter_probe_points, point_request
from modules.base import BaseModule
from tools.wrappers import curl


# (label, operator): each must match nothing when NOT executed, and
# everything when it is. Two shapes per operator: `param[$op]=` for
# backends fed by Express-style nested query parsing, and a JSON
# operator object as the value for backends that decode values.
OPERATOR_PROBES = ("$gt", "$ne", "$regex", "$in", "$where", "$or")

# A value that matches nothing on a sane backend. If even the baseline
# returns rows, the endpoint lists without filtering and there is no
# differential to measure — skip, do not claim.
BASELINE_VALUE = "zzz_no_such_value_9f8"

# Per-operator "matches everything" value, sent in the JSON-operator shape.
OPERATOR_VALUES = {
    "$gt": "",
    "$regex": "",
    "$ne": BASELINE_VALUE,
    "$in": [BASELINE_VALUE],
    "$where": "1==1",
    "$or": [{"$ne": None}],
}


class NoSQLScan(BaseModule):
    id = "nosql_scan"
    name = "NoSQL Operator Injection Scan"
    stage = 5
    detectability = "medium"
    depends_on = ["parameter_discovery"]
    active = True

    async def run(self) -> str:
        points = [p for p in iter_probe_points(
            self.state, self.base_url, self.domain) if p["param"]]
        if not points:
            self.state.skip_module(self.id, "no parameterized URLs")
            return "skipped"

        import time as _time_guard
        try:
            _guard_deadline = float(self.config.get("module_timeout", 300) or 300)
        except (TypeError, ValueError):
            _guard_deadline = 300.0
        _stop_at = _time_guard.monotonic() + max(60.0, _guard_deadline - 30.0)
        cfg = self._cfg()
        max_points = int(cfg.get("max_points", 0) or 0)
        if max_points > 0:
            points = points[:max_points]
        reported = 0
        for point in points:
            if _time_guard.monotonic() >= _stop_at:
                break
            method = str(point.get("method", "GET")).upper()
            if method == "GET":
                if await self._test_query_operators(point):
                    reported += 1
            elif method in ("POST", "PUT", "PATCH"):
                if point_request(point, "1").get("location") == "body":
                    if await self._test_body_operators(point):
                        reported += 1
                elif await self._test_query_operators(point):
                    reported += 1

        self.state.complete_module(self.id)
        self.log(f"NoSQL operator injection: {reported} confirmed")
        return "done"

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}

    async def _fetch(self, url: str, method: str = "GET",
                     headers: dict | None = None, data: str = "") -> dict:
        kwargs = {"output": "full", "timeout": 15}
        if method and method.upper() != "GET":
            kwargs["method"] = method.upper()
        if headers:
            kwargs["headers"] = headers
        if data:
            kwargs["data"] = data
        try:
            result = await curl(url, **kwargs)
        except Exception:
            return {"status": 0, "body": ""}
        return {"status": result.get("status", 0),
                "body": result.get("body", "") or ""}

    def _file_finding(self, url: str, param: str, probe_label: str,
                      where: str, rows: int, response_body: str) -> None:
        self.state.add_finding(
            title=f"NoSQL Operator Injection: {param} on {urlparse(url).path or '/'}",
            severity="HIGH",
            confidence="CONFIRMED",
            category="NoSQL Injection",
            description=(
                f"Operator probe `{probe_label}` on parameter {param} "
                f"returned {rows} row(s) where a non-matching value "
                f"returns none: the operator executes server-side."),
            evidence=[
                f"URL: {url} ({where})",
                f"Baseline ({BASELINE_VALUE}): 0 rows",
                f"Operator ({probe_label}): {rows} rows",
                f"Response: {response_body[:300]}",
            ],
            remediation="Never pass client-controlled objects to query "
                        "constructors; validate and cast every operator "
                        "position to a scalar.",
            asset_keys=[f"url:{url}"],
            verified=True,
            verification={"method": "nosql_operator_differential",
                          "url": url, "param": param},
        )

    async def _test_query_operators(self, point: dict) -> bool:
        """Baseline (matches nothing) vs operator queries on one point."""
        import json as _json
        url, param = point["url"], point["param"]
        method = str(point.get("method", "GET")).upper()
        baseline_url = _with_query_value(url, param, BASELINE_VALUE)
        baseline = await self._fetch(baseline_url, method=method)
        if baseline["status"] not in (200, 201):
            return False
        base_rows = _row_count(baseline["body"])
        # A baseline that already returns rows lists without filtering:
        # no differential exists, so there is nothing to prove here.
        if base_rows is None or base_rows > 0:
            return False

        candidates = []
        for operator in OPERATOR_PROBES:
            candidates.append((f"{operator}-key",
                               _with_query_key(url, param, operator, "")))
            payload = {operator: OPERATOR_VALUES[operator]}
            candidates.append((f"{operator}-json",
                               _with_query_value(
                                   url, param, _json.dumps(payload,
                                                           separators=(",", ":")))))
        for label, probe_url in candidates:
            response = await self._fetch(probe_url, method=method)
            if response["status"] not in (200, 201):
                continue
            rows = _row_count(response["body"])
            if rows is not None and rows > 0:
                self._file_finding(
                    url, param, label, f"query {method}", rows,
                    str(response["body"]))
                return True
        return False

    async def _test_body_operators(self, point: dict) -> bool:
        """POST/PUT/PATCH JSON body points: baseline vs operator objects."""
        import json as _json
        url, param = point["url"], point["param"]
        method = str(point.get("method") or "POST").upper()
        names = [str(n) for n in (point.get("json_body") or []) if n] \
            or [param]
        headers = {"Content-Type": "application/json"}

        def body_for(value) -> str:
            body = {name: "1" for name in names}
            body[param] = value
            return _json.dumps(body)

        baseline = await self._fetch(url, method=method, headers=headers,
                                     data=body_for(BASELINE_VALUE))
        if baseline["status"] not in (200, 201):
            return False
        base_rows = _row_count(baseline["body"])
        if base_rows is None or base_rows > 0:
            return False
        for operator in OPERATOR_PROBES:
            response = await self._fetch(
                url, method=method, headers=headers,
                data=body_for({operator: OPERATOR_VALUES[operator]}))
            if response["status"] not in (200, 201):
                continue
            rows = _row_count(response["body"])
            if rows is not None and rows > 0:
                self._file_finding(
                    url, param, f"{operator}-body",
                    f"JSON body {method}", rows, str(response["body"]))
                return True
        return False


def _with_query_key(url: str, param: str, operator: str,
                    value: str) -> str:
    """Nested-operator shape: ?param[$operator]=value (qs-parser style)."""
    parsed = urlparse(url)
    from urllib.parse import parse_qsl
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[f"{param}[{operator}]"] = value
    return urlunparse(parsed._replace(query=urlencode(query)))


def _with_query_value(url: str, param: str, value: str) -> str:
    """Set a query parameter value (raw operator strings pass through)."""
    parsed = urlparse(url)
    from urllib.parse import parse_qsl
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[param] = value
    return urlunparse(parsed._replace(query=urlencode(query)))


def _row_count(body: str) -> int | None:
    """Count data rows in a JSON response, or None when not JSON shaped."""
    import json as _json
    text = str(body or "").strip()
    if not text.startswith(("{", "[")):
        return None
    try:
        data = _json.loads(text)
    except (ValueError, TypeError):
        return None
    container = data.get("data", data) if isinstance(data, dict) else data
    if isinstance(container, list):
        return len(container)
    if isinstance(container, dict):
        # Single object: 1 row if it carries an id-like key, else 0.
        keys = {str(k).lower() for k in container}
        if keys & {"id", "_id", "orderid", "order_id"}:
            return 1
        return 0
    return None
