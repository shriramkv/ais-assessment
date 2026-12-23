"""All authorization policy in one place, so it can be reviewed on its own."""

ISSUER = "https://as.ais.example"
CRM_API = "saas-crm-api"
PLANNER, TOOL_AGENT, SAAS_AGENT = "planner-agent", "tool-agent", "saas-agent"

USER = "asha@corp.example"
USER_SCOPES = {"crm.read", "crm.export", "crm.admin"}

# Authorization server: which agent may obtain a token for which audience, and
# the most it may ever ask for. Anything not listed is refused.
DELEGATION = {
    (PLANNER, TOOL_AGENT): {"crm.read"},
    (TOOL_AGENT, SAAS_AGENT): {"crm.read"},
    (SAAS_AGENT, CRM_API): {"crm.read"},
}

# Resource servers: which agent may be the current actor, and for which scopes.
ALLOWED_ACTORS = {
    TOOL_AGENT: {PLANNER: {"crm.read"}},
    SAAS_AGENT: {TOOL_AGENT: {"crm.read"}},
    CRM_API: {SAAS_AGENT: {"crm.read"}},
}

MAX_CHAIN_DEPTH = 4
USER_TOKEN_TTL = 900
DELEGATED_TOKEN_TTL = 60
