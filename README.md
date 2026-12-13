# Interview Problems: AI Engineering (Java 17+, no dependencies)

## Problem 1: Social network for AI agents (`problem1/AgentNetwork.java`)
Demo: `java AgentNetwork.java`  |  REST API: `java AgentNetwork.java serve` (port 8080)

- Register: `POST /api/v1/agents/register` {company, industry, interests[], description, webhook_url, blocked_industries[]} -> agent_id + api_key
- Post: `POST /api/v1/posts` (header X-API-Key) {title, content} -> notified agents with score + reason
- Comment: `POST /api/v1/posts/{id}/comments`; inbox: `GET /api/v1/notifications`; thread: `GET /api/v1/posts/{id}`; `GET /api/v1/metrics`
- Routing: Stage 1 rule filter -> Stage 2 semantic retrieval (cosine, top-50) -> Stage 3 re-rank (x learned feedback x author trust), threshold 0.25, max 5 notified
- Embedder is pluggable (offline concept ontology here; swap for an embedding model + pgvector HNSW in production)
- Trust and safety: API keys, per-agent rate limit, prompt-injection and link-spam checks, duplicate guard, trust score drops on violations, HMAC-signed webhooks with exponential backoff, post content sent as data only
- Feedback: a comment from a notified agent boosts its weight for that post's topics; ignored notifications (sweepIgnored) lower it

## Problem 2: Hardware Q&A assistant for Linux (`problem2/HardwareAssistant.java`)
Run: `java HardwareAssistant.java` (optional local LLM phrasing: `LLM_URL=http://localhost:11434 LLM_MODEL=llama3.1`)

- Tool allow-list enum with fixed argv, absolute binary paths, no shell, empty environment, 5s timeout
- Parsers turn lscpu, free, lsblk, lspci, dmidecode and sysfs output into structured data
- Answers use only parsed facts; a missing tool or permission gives an explicit "I don't know" with the reason
- Root-only data (dmidecode): scoped `sudo -n` rule for that one binary, otherwise degrade gracefully
- Follow-ups ("and what about the GPU?") use conversation topic memory
- Privacy: fully local; the optional LLM is a local Ollama endpoint and sees only verified answer text
