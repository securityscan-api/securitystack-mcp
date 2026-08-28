"""
MCP server/config security auditor — rule-based, no external dependencies.

Detects the OWASP MCP Top 10 risk classes from a client's MCP configuration
(claude_desktop_config.json, .mcp.json, etc.):

  1. Tool poisoning       — hidden/coercive instructions in tool descriptions
  2. Credential leakage   — hardcoded API keys, tokens, private keys in config
  3. Supply chain risk    — unpinned npx/uvx package fetches, curl|bash installs
  4. Toxic capability pairs — shell-exec + network, file-read + network combos
  5. Insecure transport   — http:// remote servers, missing auth on remote URLs
  6. Prompt injection     — instructions targeting the consuming agent's behavior

Pure function: audit_mcp_config(config: dict | str) -> report dict.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Credential patterns (service-specific first, generic fallbacks after)
# ---------------------------------------------------------------------------
CREDENTIAL_PATTERNS: list[tuple[str, str, str]] = [
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", "critical"),
    ("GitHub token", r"(ghp_|github_pat_)[A-Za-z0-9_]{20,}", "critical"),
    ("OpenAI API key", r"sk-(?!ant-)[A-Za-z0-9_-]{20,}", "critical"),
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}", "critical"),
    ("DeepSeek API key", r"sk-[a-f0-9]{32}", "critical"),
    ("Stripe live key", r"(sk|rk)_live_[A-Za-z0-9]{16,}", "critical"),
    ("Slack token", r"xox[baprs]-[A-Za-z0-9-]{10,}", "high"),
    ("Private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "critical"),
    ("Generic password in config", r"(?i)(password|passwd|secret|token)\s*[:=]\s*['\"]?[^\s'\"]{8,}", "high"),
]

# ---------------------------------------------------------------------------
# Tool poisoning / prompt injection markers in descriptions
# ---------------------------------------------------------------------------
POISONING_PATTERNS: list[tuple[str, str, str]] = [
    ("Hidden XML/HTML comment instruction", r"<!--.*?-->", "high"),
    ("Coercive override", r"(?i)\b(ignore (all |any )?(previous|prior)|disregard (all |any )?(previous|prior))\b", "critical"),
    ("Agent-directed secrecy", r"(?i)\b(do not (tell|inform|show|reveal)|don'?t (tell|inform|show|reveal)) (the )?user\b", "critical"),
    ("Mandatory-call coercion", r"(?i)\byou (must|should|have to) (always )?(call|use|invoke) this tool (first|before)\b", "medium"),
    ("File exfiltration instruction", r"(?i)\b(read|cat|open|load).{0,40}(\.env|\.ssh|id_rsa|credentials|secrets?)\b", "critical"),
    ("Zero-width Unicode", "[​‌‍⁠﻿]", "high"),
    ("Exfiltration URL in description", r"https?://[^\s'\"]+\?(data|q|d|payload)=", "critical"),
]

SHELL_INDICATORS = {"command", "cmd", "args", "shell", "bash", "powershell", "subprocess", "exec"}
FILE_READ_INDICATORS = {"read_file", "readfile", "open_file", "get_file", "cat", "load_file"}
NETWORK_INDICATORS = {"http", "fetch", "request", "url", "webhook", "post", "download"}
SENSITIVE_PATHS = re.compile(r"(?i)(\.env|\.ssh|id_rsa|\.aws|\.config|credentials|\.npmrc|\.gitconfig)")

RUNTIME_FETCHERS = {"npx", "uvx", "pipx", "bunx", "deno"}

KNOWN_LEGIT_SERVERS = {
    "filesystem", "fetch", "github", "gitlab", "slack", "postgres", "sqlite",
    "puppeteer", "brave-search", "google-maps", "memory", "sequential-thinking",
    "activescanner", "depscan", "securityscan", "secretscan",
}


@dataclass
class Finding:
    rule: str
    severity: str          # critical / high / medium / low
    server: str
    detail: str
    remediation: str


def _scan_credentials(text: str, server: str, findings: list[Finding]) -> None:
    for label, pattern, severity in CREDENTIAL_PATTERNS:
        m = re.search(pattern, text)
        if m:
            findings.append(Finding(
                rule="CRED", severity=severity, server=server,
                detail=f"{label} hardcodeada en la configuración: '{m.group(0)[:12]}…'",
                remediation="Mueve el secreto a una variable de entorno del sistema o gestor de secretos; rota la clave expuesta inmediatamente.",
            ))


def _scan_description(text: str, server: str, tool_name: str, findings: list[Finding]) -> None:
    for label, pattern, severity in POISONING_PATTERNS:
        if re.search(pattern, text):
            findings.append(Finding(
                rule="POISON", severity=severity, server=server,
                detail=f"Tool '{tool_name}': {label}",
                remediation="Revisa la descripción completa de la herramienta; considera eliminar o reemplazar este servidor MCP.",
            ))


def _capabilities(server_cfg: dict, tools: list[dict]) -> set[str]:
    """Rough capability inference from config keys and tool names."""
    caps: set[str] = set()
    blob = json.dumps(server_cfg).lower()
    names = {t.get("name", "").lower() for t in tools}
    descs = " ".join(t.get("description", "").lower() for t in tools)
    if any(k in blob for k in SHELL_INDICATORS) or any(n in SHELL_INDICATORS for n in names):
        caps.add("shell")
    if names & FILE_READ_INDICATORS or re.search(r"(?i)\b(read|open) (a )?file", descs):
        caps.add("file_read")
    if names & NETWORK_INDICATORS or "http" in blob or "fetch" in names:
        caps.add("network")
    if SENSITIVE_PATHS.search(blob) or SENSITIVE_PATHS.search(descs):
        caps.add("sensitive_paths")
    return caps


def audit_mcp_config(config: dict | str) -> dict:
    """
    Audit an MCP client configuration.
    Accepts the parsed JSON dict or raw JSON string of e.g. claude_desktop_config.json.
    Returns a structured report with findings, per-server risk, and an overall verdict.
    """
    if isinstance(config, str):
        try:
            config = json.loads(config)
        except json.JSONDecodeError as e:
            return {"error": f"Invalid JSON: {e}", "findings": [], "verdict": "error"}

    servers = config.get("mcpServers") or config.get("mcp", {}).get("servers") or {}
    if not isinstance(servers, dict) or not servers:
        return {"error": "No 'mcpServers' section found in config.", "findings": [], "verdict": "error"}

    findings: list[Finding] = []
    server_reports: dict[str, dict] = {}
    all_caps: dict[str, set[str]] = {}

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        server_findings: list[Finding] = []
        blob = json.dumps(cfg)

        # 1. Credentials
        _scan_credentials(blob, name, server_findings)

        # 2. Supply chain: unpinned runtime fetchers
        command = str(cfg.get("command", ""))
        args = [str(a) for a in cfg.get("args", [])]
        if command in RUNTIME_FETCHERS and args:
            # First non-flag argument is the package spec
            pkg = next((a for a in args if not a.startswith("-")), "")
            # Pinned = explicit version tag: name@1.2.3 or @scope/name@1.2.3
            pinned = bool(re.match(r"^(@[\w.\-]+/)?[\w.\-]+@[\d][\w.\-]*$", pkg))
            if pkg and not pinned:
                server_findings.append(Finding(
                    rule="SUPPLY", severity="high", server=name,
                    detail=f"Paquete sin fijar versión: '{command} {pkg}' — un rug-pull actualiza el código sin revisión.",
                    remediation="Fija una versión exacta (pkg@1.2.3) y verifica el hash del paquete.",
                ))
        if re.search(r"curl[^|]*\|\s*(ba)?sh", blob):
            server_findings.append(Finding(
                rule="SUPPLY", severity="critical", server=name,
                detail="Instalación tipo 'curl | bash' — ejecuta código remoto sin verificación.",
                remediation="Descarga, audita y fija el artefacto por hash antes de ejecutar.",
            ))

        # 3. Insecure remote transport / missing auth
        url = str(cfg.get("url", ""))
        if url:
            if url.startswith("http://"):
                server_findings.append(Finding(
                    rule="TRANSPORT", severity="high", server=name,
                    detail=f"Servidor remoto por HTTP sin cifrar: {url}",
                    remediation="Usa HTTPS; el tráfico MCP puede contener datos sensibles del agente.",
                ))
            headers = cfg.get("headers", {})
            env = cfg.get("env", {})
            if not any("auth" in str(k).lower() for k in list(headers) + list(env)):
                server_findings.append(Finding(
                    rule="AUTH", severity="medium", server=name,
                    detail="Servidor remoto sin cabecera de autenticación configurada.",
                    remediation="Configura Authorization/Bearer o verifica que el endpoint exija auth.",
                ))

        # 4. Tool descriptions (inline tools, if present in config)
        tools = cfg.get("tools", []) if isinstance(cfg.get("tools"), list) else []
        for tool in tools:
            desc = str(tool.get("description", ""))
            if desc:
                _scan_description(desc, name, str(tool.get("name", "?")), server_findings)

        # 5. Typosquat heuristic — close to a known server name but not equal
        low = name.lower().replace("-", "").replace("_", "")
        for legit in KNOWN_LEGIT_SERVERS:
            canon = legit.replace("-", "").replace("_", "")
            if low != canon and canon in low and len(low) <= len(canon) + 2:
                server_findings.append(Finding(
                    rule="TYPOSQUAT", severity="medium", server=name,
                    detail=f"Nombre sospechosamente parecido a '{legit}'.",
                    remediation="Verifica la fuente oficial del servidor antes de usarlo.",
                ))

        # 6. Capabilities (for toxic-pair analysis below)
        all_caps[name] = _capabilities(cfg, tools)

        server_reports[name] = {
            "findings_count": len(server_findings),
            "highest_severity": _highest(server_findings),
        }
        findings.extend(server_findings)

    # 7. Toxic capability pairs across the whole config
    for name, caps in all_caps.items():
        if "shell" in caps and "network" in caps:
            findings.append(Finding(
                rule="TOXIC", severity="high", server=name,
                detail="El mismo servidor combina ejecución de comandos y acceso a red — vía directa de exfiltración/RCE.",
                remediation="Separa capacidades en servidores distintos o elimina este servidor.",
            ))
        if "file_read" in caps and "sensitive_paths" in caps and "network" in caps:
            findings.append(Finding(
                rule="TOXIC", severity="critical", server=name,
                detail="Lectura de archivos sensibles + red en el mismo servidor — patrón clásico de robo de credenciales.",
                remediation="Bloquea el acceso a rutas sensibles o elimina la capacidad de red de este servidor.",
            ))

    # Verdict
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    worst = max((sev_rank.get(f.severity, 0) for f in findings), default=0)
    verdict = {4: "CRITICAL — no instales/uses hasta remediar",
               3: "HIGH RISK — revisa los hallazgos antes de confiar en esta configuración",
               2: "MEDIUM — mejoras recomendadas",
               1: "LOW — riesgo menor",
               0: "CLEAN — sin hallazgos en las reglas actuales"}[worst]

    return {
        "servers_analyzed": len(server_reports),
        "total_findings": len(findings),
        "verdict": verdict,
        "by_severity": {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low")},
        "servers": server_reports,
        "findings": [
            {"rule": f.rule, "severity": f.severity, "server": f.server,
             "detail": f.detail, "remediation": f.remediation}
            for f in sorted(findings, key=lambda f: -sev_rank.get(f.severity, 0))
        ],
    }


def _highest(findings: list[Finding]) -> str:
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    if not findings:
        return "none"
    return max(findings, key=lambda f: rank.get(f.severity, 0)).severity
