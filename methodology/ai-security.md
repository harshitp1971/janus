# AI / LLM & RAG Application Security

> Sources: OWASP Top 10 for LLM Applications, OWASP API1 (BOLA) / API10.
> Janus: `ai_surface` (`ai-security` category).

## What
AI assistants, chat completions gateways, Model Context Protocol (MCP) endpoints, and RAG applications handle sensitive tenant documents, conversation threads, and URL/tool fetchers. Common flaws include unauthenticated inference/RAG APIs, cross-tenant conversation/vector retrieval (BOLA), leaked system prompts or provider API keys, and SSRF via document/webpage URL tools.

## Detection Checks (`ai_surface`)
1. **Passive Discovery & Prompt/Key Leakage:**
   - Identifies `/v*/chat/completions`, `/api/chat`, `/api/rag`, `/api/agent`, `/mcp`, `/threads/*`, `/conversations/*` endpoints and flags leaked system prompts or `sk-` API key patterns.
2. **Active Non-Destructive Probes:**
   - `ai_unauth_endpoint_accessible`: Strips `Authorization`/`Cookie` on captured AI endpoints and confirms non-error responses.
   - `ai_cross_tenant_context_leak`: Uses 3-way A/B replay on thread/history/RAG endpoints to prove User B can read User A context.
   - `ai_tool_ssrf_oob`: Substitutes controlled `ctx.oob` canary URLs into URL/document parameters and polls OOB callback confirmation.

## Remediation
Authenticate all inference/RAG routes, bind vector indexes and conversation thread lookups strictly to the authenticated tenant ID, redact system prompts/credentials from API responses, and enforce outbound allowlists + private-IP blocking in AI tool fetchers.

