# AI / LLM, RAG & Agent Application Security — deep

> Sources: OWASP Top 10 for LLM Applications 2025 (`https://genai.owasp.org/llm-top-10/`), OWASP API1 (BOLA) / API10, "The Dark Side of LLMs" (arXiv 2507.06850), PortSwigger Web LLM attacks Academy.
> Tools: Burp Collaborator / **interactsh** (tool-SSRF OOB), **garak** / **promptmap** (prompt-injection fuzzing, manual). Janus: `ai_surface` (`ai-security` category) + `ssrf_surface` (tool SSRF) + 3-way A/B replay (cross-tenant).

## What
AI assistants, chat/completions gateways, Model Context Protocol (MCP) servers, RAG pipelines, and tool-calling agents mix **trusted instructions** (system prompt) with **untrusted data** (user input, retrieved documents, fetched web pages, tool output). The root flaw is that the model cannot reliably separate instructions from data, so attacker text in any ingested channel can steer behaviour. Layered on top are classic web bugs the AI surface exposes: unauthenticated inference/RAG routes, cross-tenant conversation/vector retrieval (BOLA), leaked system prompts / provider keys, and SSRF/XSS via tool fetchers and rendered output.

## OWASP LLM Top 10 (2025) mapping
- **LLM01 Prompt Injection** — direct ("ignore previous instructions…") and **indirect** (payload hidden in a retrieved doc, web page, email, filename, image metadata, or tool result the model later reads).
- **LLM02 Sensitive Information Disclosure** — PII / secrets / other users' data surfaced in context or output.
- **LLM03 Supply Chain** — poisoned base models, adapters/LoRA, plugins, MCP servers, or RAG data sources (see `dependency-confusion`).
- **LLM04 Data & Model Poisoning** — a few planted documents in a fine-tune set or RAG index steer later answers.
- **LLM05 Improper Output Handling** — treating model output as trusted → XSS, CSRF, SSRF, SQLi, path traversal, or RCE once it is rendered or executed downstream.
- **LLM06 Excessive Agency** — too many tools / permissions / autonomy; injected instructions invoke state-changing tools.
- **LLM07 System Prompt Leakage** — the prompt itself reveals secrets, rules, or internal endpoints.
- **LLM08 Vector & Embedding Weaknesses** — RAG index poisoning, cross-tenant embedding retrieval, embedding inversion.
- **LLM09 Misinformation** / **LLM10 Unbounded Consumption** — hallucinated actions; token / cost / wallet DoS.

## Detection Checks (`ai_surface`)
1. **Passive discovery & leakage:** locate `/v*/chat/completions`, `/api/chat|rag|agent`, `/mcp`, `/threads/*`, `/conversations/*`, `/assistants/*`; flag leaked system prompts and `sk-`/provider key patterns in responses.
2. **Active non-destructive probes:** `ai_unauth_endpoint_accessible` (strip Authorization/Cookie), `ai_cross_tenant_context_leak` (3-way A/B on thread/history/RAG → B reads A's context), `ai_tool_ssrf_oob` (controlled OOB canary into URL/document tool parameters).

## Methodology
1. Map every channel the model ingests — user prompt, uploaded files, RAG/vector store, connected tools/plugins/MCP, web/URL fetchers — and treat each as an injection surface.
2. Test **direct** injection with benign canaries only (ask the model to emit a fixed marker or echo its system prompt); never inject destructive instructions.
3. Test **indirect** injection: plant a benign canary instruction in a channel the model later reads (a document you upload, a profile field, a page a tool fetches) and check whether the marker surfaces in a later answer.
4. Probe **RAG / vector isolation** with 3-way A/B: confirm User B's query cannot retrieve User A's documents or embeddings (BOLA on the knowledge base).
5. Probe **insecure output handling**: craft input that makes the model emit HTML/JS, a markdown image/link, or SQL, then check whether the frontend renders it (XSS) or a backend executes it — pivot to the `xss`, `injection-sqli-nosqli`, and `ssrf` playbooks.
6. Enumerate **tool / function schemas** (often leaked in responses or an OpenAPI doc) and test whether injected instructions can invoke a state-changing tool the user should not reach (excessive agency).
7. Test **tool SSRF**: substitute controlled OOB canary URLs into any document / webpage / image tool parameter and poll for callbacks.
8. Attempt **system-prompt / key extraction** via prompt leakage and inspect responses and streaming chunks for credentials or internal endpoints.

## Signals
Unauthenticated AI route returns a completion; A/B replay returns another tenant's thread or RAG content; a marker planted in an uploaded/retrieved document appears in a later completion; model output is reflected unescaped into the DOM; OOB callback from a tool fetcher; `sk-`/system-prompt text in a response body.

## Remediation
Authenticate every inference/RAG/agent route and bind vector indexes and thread lookups strictly to the authenticated tenant. Treat **all** model output as untrusted — context-encode before rendering, never `eval`/exec it, and gate tool calls behind per-action authorization with least-privilege scopes and human-in-the-loop on state-changing actions. Separate instructions from data (structured roles, delimiting/"spotlighting" of untrusted content), redact system prompts and keys from responses, and enforce outbound allowlists + private-IP blocking in fetchers. System-prompt instructions to "ignore injection" are not a reliable control.
