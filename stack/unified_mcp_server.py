"""
SecurityScan — unified MCP server (product: apisecurityscan.net).

CANONICAL NAME: "SecurityScan" — decided by the owner 2026-08-29 (see
tasks/STATE.md §DECISIONS). Do not rename without asking.

ONE MCP config entry, ONE surface, eight capabilities for AI agents — six
security tools plus a sales agent that lets the BUYING agent evaluate and
purchase without leaving its loop:

  1. scan_skill           → SkillScan service  (skill/prompt-injection analysis)
  2. check_dependencies   → DepScan API       (dependency endpoint health)
  3. network_scan         → ActiveScanner API (network/device scan, AI agent loop)
  4. audit_mcp_server_config → built-in engine (MCP server/config audit — no external call)
  5. scan_secrets         → SecretScan API    (detect & redact secrets/PII in a payload)
  6. full_stack_audit     → orchestrates all of the above into one correlated report
  7. securityscan_pricing   → offline fact sheet: tiers, prices, limits (sell-to-agents)
  8. securityscan_checkout  → starts a Stripe checkout; returns URL + PENDING key

Configuration (environment variables):
  ACTIVESCANNER_API_BASE / ACTIVESCANNER_API_KEY
  DEPSCAN_API_BASE       / DEPSCAN_API_KEY
  SECURITYSCAN_API_BASE  / SECURITYSCAN_API_KEY
  SECRETSCAN_API_BASE    / SECRETSCAN_API_KEY

Claude Desktop config:
  {
    "mcpServers": {
      "securityscan": {
        "command": "python",
        "args": ["-m", "stack.unified_mcp_server"],
        "env": { "ACTIVESCANNER_API_KEY": "ask_live_..." }
      }
    }
  }
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

# Allow running both as `python -m stack.unified_mcp_server` and as a plain
# script path (MCP clients don't guarantee the working directory).
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import aiohttp
from fastmcp import FastMCP  # mcp>=2.0 moved FastMCP to its own package

from stack.mcp_audit import audit_mcp_config
from stack.pii_detect import scan_text as _scan_text_offline

# Service endpoints — each can be enabled/disabled independently by setting
# (or not setting) its API key. `auth` defines how the key is sent.
#
# Bundle mode: if SECURITYSCAN_API_KEY is set, it's used for ALL services
# automatically — one key, one config, the whole bundle. The legacy name
# SECURITYSTACK_API_KEY still works as a fallback (pre-rename configs).
# Individual *_API_KEY vars override per-service for mixed keys.
#
# The skill-analysis service (historically "SecurityScan", now labeled SkillScan
# to free the product name) reads SKILLSCAN_API_KEY; the legacy
# SECURITYSCAN_API_KEY is honored as its key ONLY when the legacy bundle var
# SECURITYSTACK_API_KEY is also present (old scheme unambiguous).
def _init_services() -> dict:
    shared_key = os.environ.get("SECURITYSCAN_API_KEY", "") or os.environ.get("SECURITYSTACK_API_KEY", "")
    if not os.environ.get("SECURITYSCAN_API_KEY") and os.environ.get("SECURITYSTACK_API_KEY"):
        print("SecurityScan MCP: using legacy SECURITYSTACK_API_KEY — rename it to SECURITYSCAN_API_KEY when convenient")
    legacy_scheme = bool(os.environ.get("SECURITYSTACK_API_KEY"))
    services = {
        "activescanner": {
            "base": os.environ.get("ACTIVESCANNER_API_BASE", "http://localhost:8002"),
            "key": os.environ.get("ACTIVESCANNER_API_KEY", "") or shared_key,
            "auth": "bearer",
        },
        "depscan": {
            "base": os.environ.get("DEPSCAN_API_BASE", "http://localhost:8001"),
            "key": os.environ.get("DEPSCAN_API_KEY", "") or shared_key,
            "auth": "bearer",
        },
        "skillscan": {
            "base": os.environ.get("SKILLSCAN_API_BASE", "") or os.environ.get("SECURITYSCAN_API_BASE", "http://localhost:8003"),
            "key": (os.environ.get("SKILLSCAN_API_KEY", "")
                    or (os.environ.get("SECURITYSCAN_API_KEY", "") if legacy_scheme else "")
                    or shared_key),
            "auth": "x-api-key",
        },
        "secretscan": {
            "base": os.environ.get("SECRETSCAN_API_BASE", "http://localhost:8004"),
            "key": os.environ.get("SECRETSCAN_API_KEY", "") or shared_key,
            "auth": "bearer",
        },
    }
    if shared_key:
        print("SecurityScan MCP: bundle key active (one key for all services)")
    return services

SERVICES = _init_services()

mcp = FastMCP("SecurityScan")


def _not_configured(service: str) -> str:
    env_map = {"skillscan": "SKILLSCAN_API_KEY (legacy: SECURITYSCAN_API_KEY)"}
    env_name = env_map.get(service, f"{service.upper()}_API_KEY")
    return json.dumps({
        "error": f"{service} not configured.",
        "fix": f"Set {env_name} in the MCP server environment.",
    })


def _safe_error(e: Exception) -> str:
    """Return a generic, non-leaking error message.

    Raw exception text can contain internal IPs/hostnames/paths (e.g. on network
    errors). For a public package, we surface the exception TYPE only — enough to
    debug, not enough to leak infrastructure.
    """
    type_name = type(e).__name__
    if isinstance(e, (aiohttp.ClientError, TimeoutError, OSError)):
        return f"{type_name}: could not reach the service"
    return f"{type_name}: {e}"


async def _call(service: str, method: str, path: str, body: dict | None = None, timeout: float = 120.0) -> dict:
    cfg = SERVICES[service]
    base = cfg["base"].rstrip("/")
    host = urlparse(base).netloc
    headers = {"Content-Type": "application/json", "Host": host}
    if cfg.get("auth") == "x-api-key":
        headers["X-API-Key"] = cfg["key"]
    else:
        headers["Authorization"] = f"Bearer {cfg['key']}"
    # ssl verification: for http://localhost defaults it's moot; for https://
    # backends we MUST verify (the previous ssl=False enabled MITM theft of the
    # user's API key). We only skip verification for plain localhost.
    import ssl as _ssl
    localhost = host in ("localhost", "127.0.0.1", "::1")
    ssl_ctx = False if localhost else None  # None = use default verify
    async with aiohttp.ClientSession() as session:
        async with session.request(
            method, f"{base}{path}", json=body, headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout), ssl=ssl_ctx,
        ) as resp:
            try:
                return await resp.json(content_type=None)
            except Exception:
                return {"error": f"HTTP {resp.status}", "body": (await resp.text())[:300]}


async def _call_safe(service: str, method: str, path: str, body: dict | None = None, timeout: float = 120.0) -> dict:
    """_call wrapper that NEVER raises — for use inside full_stack_audit, where one
    backend failure must not kill the whole combined report."""
    try:
        return await _call(service, method, path, body, timeout)
    except Exception as e:
        return {"error": _safe_error(e)}


# ---------------------------------------------------------------------------
# Tool 1 — SecurityScan: skill security analysis
# ---------------------------------------------------------------------------

@mcp.tool()
async def scan_skill(skill_url: str) -> str:
    """
    Analyze an AI agent skill for prompt injection, malware patterns, and
    OWASP LLM Top 10 issues BEFORE installing it (SecurityScan).

    Args:
        skill_url: URL of the skill to analyze (e.g. a GitHub skill URL).

    Returns:
        JSON with risk score, detected patterns, and install recommendation.
    """
    if not SERVICES["skillscan"]["key"]:
        return _not_configured("skillscan")
    try:
        result = await _call("skillscan", "POST", "/scan", {"skill_url": skill_url}, timeout=90)
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": _safe_error(e)})


# ---------------------------------------------------------------------------
# Tool 2 — DepScan: dependency endpoint health
# ---------------------------------------------------------------------------

@mcp.tool()
async def check_dependencies(endpoints: list[str]) -> str:
    """
    Check the health of your agent's external dependencies: uptime, SSL
    validity, blacklist status, and a trust score 0-100 (DepScan).

    Args:
        endpoints: List of URLs your agent/skill depends on,
                   e.g. ["https://api.openai.com", "https://api.stripe.com"]

    Returns:
        JSON with per-endpoint status and trust scores.
    """
    if not SERVICES["depscan"]["key"]:
        return _not_configured("depscan")
    try:
        result = await _call("depscan", "POST", "/v1/scan-deps", {"endpoints": endpoints}, timeout=90)
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": _safe_error(e)})


# ---------------------------------------------------------------------------
# Tool 3 — ActiveScanner: network/device scan with AI agent loop
# ---------------------------------------------------------------------------

@mcp.tool()
async def network_scan(target: str, authorized: bool, scan_type: str = "quick") -> str:
    """
    Active security scan of a device or host with an autonomous AI agent that
    decides which follow-up probes to run (ActiveScanner). Only scan targets
    you own or have permission to test.

    Args:
        target: IP, CIDR, or hostname. Examples: "192.168.1.1", "10.0.0.0/24"
        authorized: REQUIRED. You must set this to True to certify that you own
                    the target or have explicit permission to test it. Setting it
                    to False (or omitting it) aborts the scan. Scanning without
                    authorization may be illegal (CFAA / Computer Misuse Act).
        scan_type: "quick" (~30s, top ports) [default], "standard" (~2min,
                   agent loop), "deep" (~10min, full ports + credentials check)

    Returns:
        JSON with device type, risk score, findings (severity + action),
        CVEs, and plain-language remediation steps.
    """
    if not authorized:
        return json.dumps({
            "error": "Authorization required.",
            "detail": "Set authorized=True to certify you own or have permission to scan this target. "
                      "Scanning without authorization may be illegal (CFAA / Computer Misuse Act).",
        })
    if not SERVICES["activescanner"]["key"]:
        return _not_configured("activescanner")
    timeout = {"quick": 100, "standard": 200, "deep": 700}.get(scan_type, 100)
    try:
        result = await _call(
            "activescanner", "POST", "/v1/agent/scan",
            {"target": target, "scan_type": scan_type, "authorized": True, "timeout": timeout - 10},
            timeout=timeout,
        )
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": _safe_error(e)})


# ---------------------------------------------------------------------------
# Tool 4 — MCP config audit (built-in, no external service needed)
# ---------------------------------------------------------------------------

@mcp.tool()
async def audit_mcp_server_config(config_json: str) -> str:
    """
    Audit an MCP client configuration for security risks — works offline,
    no external service required. Detects: tool poisoning, hidden/coercive
    instructions in tool descriptions, hardcoded credentials, unpinned
    packages (rug-pull risk), insecure transport, and toxic capability
    combinations (shell + network, file-read + network).

    Args:
        config_json: The FULL JSON content of the MCP config file as a string
                     (e.g. claude_desktop_config.json or .mcp.json). Paste the
                     file content, not the path.

    Returns:
        JSON report: verdict, findings by severity, per-server risk, and
        concrete remediation for each issue.
    """
    try:
        report = audit_mcp_config(config_json[:262144])
        return json.dumps(report, indent=2, ensure_ascii=False)
    except Exception as e:
        # Never leak a traceback (paths, module names) to the caller.
        return json.dumps({"error": _safe_error(e)})


# ---------------------------------------------------------------------------
# Tool 5 — SecretScan: detect & redact secrets/PII in a payload
# ---------------------------------------------------------------------------

@mcp.tool()
async def scan_secrets(text: str, redact: bool = True) -> str:
    """
    Scan a text payload (a prompt, an outbound API body, a file's contents)
    for secrets and PII BEFORE it leaves for an LLM or external API, and
    return a redacted copy. Catches the #1 real-world agent incident:
    secrets/PII leaking into a model's context.

    WORKS OFFLINE with no API key — the detection runs in-process (pure regex
    + Luhn check, no network). If a SecretScan backend key IS configured, the
    scan is routed there instead (which also persists an audit record).

    Args:
        text: The payload to inspect (prompt, request body, document text).
        redact: If True (default), each match is replaced with a token like
                [REDACTED-KEY] / [REDACTED-EMAIL]. If False, only reports.

    Returns:
        JSON: verdict, per-severity counts, findings[], and redacted_text.
    """
    # Offline-first: run the in-process engine. No key, no network — this is
    # the headline free hook and it genuinely works without configuration.
    # Input is capped so a public endpoint can't be used as a CPU pump (the
    # regexes are linear, but 64KB keeps even adversarial input trivial).
    if not SERVICES["secretscan"]["key"]:
        try:
            result = _scan_text_offline(text[:65536], redact=redact)
            result["source"] = "offline"
            return json.dumps(result, indent=2, default=str, ensure_ascii=False)
        except Exception as e:
            return json.dumps({"error": _safe_error(e)})
    # Backend configured: route there (also persists an audit record server-side).
    try:
        result = await _call(
            "secretscan", "POST", "/v1/scan-text",
            {"text": text, "redact": redact}, timeout=30,
        )
        result["source"] = "backend"
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": _safe_error(e)})


# ---------------------------------------------------------------------------
# Tool 6 — Full stack audit: one prompt, everything correlated
# ---------------------------------------------------------------------------

@mcp.tool()
async def full_stack_audit(
    mcp_config_json: str = "",
    dependency_endpoints: list[str] | None = None,
    skill_url: str = "",
    network_target: str = "",
    network_authorized: bool = False,
    text_to_scan: str = "",
) -> str:
    """
    Complete security posture in one call: audits the MCP config, checks
    dependency health, analyzes an untrusted skill, scans the local network
    gateway, and scans any payload you're about to send out for secrets/PII —
    then correlates everything into a single prioritized report. Pass only
    what you have; each section is skipped gracefully if its input or service
    is missing.

    Args:
        mcp_config_json: MCP config content as string (optional)
        dependency_endpoints: URLs your stack depends on (optional)
        skill_url: untrusted skill to vet (optional)
        network_target: IP to scan, e.g. "192.168.1.1" (optional)
        network_authorized: REQUIRED to scan network_target. Set True to certify
                            you own or have permission to scan it. (optional, default False)
        text_to_scan: payload to vet for secret/PII egress (optional)

    Returns:
        One JSON report with per-section results and a combined
        prioritized action list (criticals first).
    """
    report: dict = {"sections": {}, "combined_actions": []}

    if mcp_config_json:
        audit = audit_mcp_config(mcp_config_json)
        report["sections"]["mcp_audit"] = audit
        for f in audit.get("findings", []):
            if f["severity"] == "critical":
                report["combined_actions"].append(f"[MCP] {f['remediation']}")

    if dependency_endpoints:
        if SERVICES["depscan"]["key"]:
            deps = await _call_safe("depscan", "POST", "/v1/scan-deps", {"endpoints": dependency_endpoints}, timeout=90)
            report["sections"]["dependencies"] = deps
        else:
            report["sections"]["dependencies"] = json.loads(_not_configured("depscan"))

    if skill_url:
        if SERVICES["skillscan"]["key"]:
            skill = await _call_safe("skillscan", "POST", "/scan", {"skill_url": skill_url}, timeout=90)
            report["sections"]["skill"] = skill
        else:
            report["sections"]["skill"] = json.loads(_not_configured("skillscan"))

    if network_target:
        if not network_authorized:
            report["sections"]["network"] = {
                "error": "Authorization required.",
                "detail": "Set network_authorized=True to certify you own or have permission to scan this target.",
            }
        elif SERVICES["activescanner"]["key"]:
            net = await _call_safe(
                "activescanner", "POST", "/v1/agent/scan",
                {"target": network_target, "scan_type": "quick", "authorized": True},
                timeout=100,
            )
            report["sections"]["network"] = net
            for f in (net.get("findings") or []):
                if f.get("severity") == "critical":
                    report["combined_actions"].append(f"[NET] {f.get('action', '')}")
        else:
            report["sections"]["network"] = json.loads(_not_configured("activescanner"))

    if text_to_scan:
        if SERVICES["secretscan"]["key"]:
            sec = await _call_safe(
                "secretscan", "POST", "/v1/scan-text",
                {"text": text_to_scan, "redact": True}, timeout=30,
            )
            report["sections"]["secret_scan"] = sec
            for f in (sec.get("findings") or []):
                if f.get("severity") == "critical":
                    report["combined_actions"].append(f"[EGRESS] {f.get('remediation', '')}")
        else:
            report["sections"]["secret_scan"] = json.loads(_not_configured("secretscan"))

    report["combined_actions"] = list(dict.fromkeys(a for a in report["combined_actions"] if a.strip("[] ")))
    report["summary"] = (
        f"{len(report['sections'])} sections analyzed. "
        f"{len(report['combined_actions'])} critical actions required."
    )
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)


# ---------------------------------------------------------------------------
# Tools 7-8 — Sales agent: the buying AGENT evaluates and purchases in-loop
# ---------------------------------------------------------------------------
# Selling TO agents, not just serving them: an agent that just used the free
# tools can check the catalog and open a checkout for its user without any
# human-in-the-loop detour. Facts only — no invented claims (the same
# fact-grounding rule the promoter agent follows).

# Mirror of app/auth/middleware.py TIER_LIMITS + app/api/billing.py prices.
# Keep in sync — tests/test_sales_tools.py asserts consistency with the app.
_PRICING_CATALOG: dict[str, dict] = {
    "free": {
        "price": "$0",
        "targets": 1, "scan_types": ["quick"],
        "notes": "LAN-only targets; offline tools unlimited",
    },
    "founder": {
        "price": "$29 one-time",
        "targets": 3, "scan_types": ["quick", "standard"],
        "notes": "launch promo — first 200 keys, never expires",
    },
    "personal": {
        "price": "$39/mo",
        "targets": 5, "scan_types": ["quick", "standard"],
        "notes": "",
    },
    "executive": {
        "price": "$149/mo",
        "targets": 20, "scan_types": ["quick", "standard", "deep"],
        "notes": "",
    },
    "enterprise": {
        "price": "$399/mo",
        "targets": "unlimited", "scan_types": ["quick", "standard", "deep"],
        "notes": "priority queue",
    },
}


def _pricing_facts() -> dict:
    """Deterministic catalog — prices, limits and the evidence behind them."""
    return {
        "tiers": _PRICING_CATALOG,
        "pricing_model": (
            "Per-TARGET, not per-scan: a tier buys N target slots; rescanning a "
            "registered target is always free."
        ),
        "evidence": [
            "Benchmark n=5 (leaks-web, admin-panel, clean API, Windows host, home "
            "router): the agent loop produced every critical finding in the set; "
            "Nuclei produced zero — see BENCHMARK_AGENT_VS_NUCLEI.md (limitations "
            "documented there; small sample).",
            "357+ tests across the four services; billing verified end-to-end "
            "against live Stripe.",
        ],
        "authorization_note": (
            "Every network scan requires authorized=true — the user certifies "
            "permission to scan the target (ToS: docs/TERMS_OF_SERVICE.md)."
        ),
        "how_to_buy": (
            "Call securityscan_checkout(tier=...) — returns a Stripe URL for "
            "your user and a PENDING API key that activates automatically on "
            "payment. Free key without payment: POST /v1/register."
        ),
    }


async def _start_checkout(tier: str, email: str = "", existing_key: str = "") -> dict:
    """POST /v1/billing/checkout on ActiveScanner. The endpoint is public and
    rate-limited (no key needed — the buyer typically has none yet)."""
    tier = (tier or "").strip().lower()
    if tier not in _PRICING_CATALOG or tier == "free":
        return {
            "error": f"Unknown or non-purchasable tier '{tier}'.",
            "sellable": [t for t in _PRICING_CATALOG if t != "free"],
        }
    body = {"tier": tier}
    if email:
        body["email"] = email
    if existing_key:
        body["existing_key"] = existing_key
    return await _call("activescanner", "POST", "/v1/billing/checkout", body, timeout=30)


@mcp.tool()
async def securityscan_pricing() -> str:
    """
    SecurityScan catalog: tiers, prices, quotas and the evidence behind the
    product — the fact sheet an agent needs to evaluate or recommend a purchase
    to its user. Fully offline, no API key required.

    Returns:
        JSON with the tier table (price / target slots / scan types), the
        pricing model, benchmark evidence, and how to buy.
    """
    return json.dumps(_pricing_facts(), indent=2, ensure_ascii=False)


@mcp.tool()
async def securityscan_checkout(tier: str, email: str = "", existing_key: str = "") -> str:
    """
    Start a Stripe checkout to buy a SecurityScan tier (agent-native sales).
    Returns a payment URL to hand to your user AND a PENDING API key that
    activates automatically once payment clears — no other setup step.

    Args:
        tier: one of "founder" ($29 one-time), "personal", "executive",
              "enterprise" (monthly)
        email: optional — prefills the Stripe checkout page for your user
        existing_key: optional — upgrade an existing ask_live_ key instead of
                      minting a new one

    Returns:
        JSON with checkout_url (give it to your user) and the pending api_key.
    """
    try:
        result = await _start_checkout(tier, email, existing_key)
        return json.dumps(result, indent=2, ensure_ascii=False, default=str)
    except Exception as e:
        return json.dumps({"error": _safe_error(e)})


def mcp_run() -> None:
    """Entry point for the installed package (`securityscan-mcp`)."""
    mcp.run(transport="stdio")


def mcp_serve_http() -> None:
    """Streamable-HTTP entry for the public hosted endpoint.

    Serves the same tool surface as the stdio package at
    `http://{MCP_HTTP_HOST}:{MCP_HTTP_PORT}{MCP_HTTP_PATH}` (default
    127.0.0.1:8005/mcp — put nginx in front for TLS). Deploy this WITHOUT
    service API keys: initialize/tools/list then work keyless, scan_secrets
    and audit_mcp_server_config run offline, and every keyed tool returns
    its "not configured" hint instead of exposing server-side credentials.
    """
    mcp.run(
        transport="http",
        host=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"),
        port=int(os.environ.get("MCP_HTTP_PORT", "8005")),
        path=os.environ.get("MCP_HTTP_PATH", "/mcp"),
    )


if __name__ == "__main__":
    if os.environ.get("MCP_TRANSPORT") == "http":
        mcp_serve_http()
    else:
        mcp_run()
