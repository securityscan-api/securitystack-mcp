# SecurityStack MCP — Quickstart

> From zero to "my agent just found a security issue" in under 2 minutes.

## 1. Get an API key (free, no credit card)

```bash
curl -X POST https://scan.apisecurityscan.net/v1/register \
  -H "Content-Type: application/json" \
  -d '{"name":"my-agent"}'
```

Returns:
```json
{
  "api_key": "ask_live_...",
  "tier": "free",
  "message": "API key created. Free tier: LAN-only, quick scans, max 1 target."
}
```

**Copy the key.** That's the only credential you need.

## 2. Install the MCP server

```bash
pip install securitystack-mcp
```

Works on Linux, macOS, Windows. Python 3.11+. [PyPI page](https://pypi.org/project/securitystack-mcp/).

## 3. Add it to your agent

**Claude Desktop** (`claude_desktop_config.json` or `~/.claude.json`):

```json
{
  "mcpServers": {
    "securitystack": {
      "command": "python",
      "args": ["-m", "stack.unified_mcp_server"],
      "env": {
        "SECURITYSTACK_API_KEY": "ask_live_YOUR_KEY_HERE"
      }
    }
  }
}
```

That's it. One key, one config, all eight tools.

## 4. Verify

```bash
claude mcp list
# securitystack ... Connected
```

Then ask your agent any of these:

---

## What to ask your agent

### "Audit my MCP config for security risks"
Paste your `claude_desktop_config.json` and the agent runs `audit_mcp_server_config` —
detects tool poisoning, leaked credentials, unpinned supply-chain packages, and
toxic capability combinations. **No API key needed — runs offline.**

### "Scan this prompt for secrets before I send it to GPT"
Paste your prompt and the agent runs `scan_secrets` — detects API keys, tokens,
PII (email, phone, SSN, credit card, IBAN) and returns a redacted version with
`[REDACTED-KEY]` / `[REDACTED-EMAIL]` placeholders. **No API key needed.**

### "Is this skill safe to install?"
Paste a skill URL and the agent runs `scan_skill` — checks for prompt injection,
malware patterns, and OWASP LLM Top 10 issues before you install it.

### "Check if my dependencies are healthy"
```
List the URLs your agent depends on and the agent runs check_dependencies —
uptime, SSL validity, blacklist status, trust score per endpoint.
```

### "Scan my router for vulnerabilities"
```
The agent runs network_scan against your target (you must own it / have
permission). Discovers open ports, looks up CVEs, and the autonomous AI
agent decides what to probe next — admin panels, default credentials,
sensitive paths.
```

### "Run a full security audit of everything"
```
Pass your MCP config, dependencies, a skill URL, and a network target —
full_stack_audit correlates all four into one prioritized report.
```

---

## The eight tools at a glance

| Tool | What it does | Needs a key? |
|------|-------------|--------------|
| `audit_mcp_server_config` | Find poisoned MCP configs, leaked creds, supply-chain risks | **No** — offline |
| `scan_secrets` | Detect & redact secrets/PII before egress to an LLM | **No** — offline |
| `scan_skill` | Vet untrusted skills for prompt injection / malware | Yes |
| `check_dependencies` | Health check of endpoints (uptime, SSL, trust score) | Yes |
| `network_scan` | Active scan with autonomous AI agent loop | Yes (+ `authorized: true`) |
| `full_stack_audit` | All of the above in one correlated report | Per-tool |

## Tiers

| Tier | Price | What you get |
|------|-------|-------------|
| **Free** | $0 | Offline tools unlimited, LAN scan (1 target, quick only) |
| **Founder** | $29 once | 3 targets (any), standard scans (agent loop), never expires |
| **Personal** | $39/mo | 5 targets, standard scans |
| **Executive** | $149/mo | 20 targets, deep scans |
| **Enterprise** | $399/mo | Unlimited targets, priority queue, dedicated IPs |

One key covers the whole stack: set `SECURITYSTACK_API_KEY` and every tool works
with the quotas of your tier.

Get your free key: `curl -X POST https://scan.apisecurityscan.net/v1/register -d '{}'`

## Troubleshooting

- **Tool returns "not configured"**: your API key is missing or wrong. Set `SECURITYSTACK_API_KEY` in the MCP config env.
- **scan_secrets and audit_mcp work but others don't**: those two are offline (no key needed). The rest need a valid key from `/v1/register`.
- **network_scan says "LAN-only"**: the free tier restricts scanning to private IPs (192.168.x.x). Upgrade for external targets.
