# HUNTER Assistant — SOC analyst chat (Groq + Llama 3.3 70B)

The HUNTER Assistant is a SOC analyst copilot embedded in the HUNTER
admin portal. It is a **separate** AI capability from the existing
Ollama-backed NLP pipeline that powers hunt summaries. Ollama is
unaffected by this feature and is **never** used as a fallback when
Groq is unavailable.

## Scope

- **Audience:** SOC admins only (`admin_soc` role). Client users have
  no access to this endpoint.
- **Model:** `llama-3.3-70b-versatile` served by the Groq API.
- **Use cases:** explaining alerts and IoCs, suggesting investigation
  steps, drafting Secureworks TQL / Sigma queries, summarising hunt
  results, and analysing stored Wazuh / OpenVAS / CrowdStrike /
  Secureworks data.
- **Data boundary:** the assistant reads only **stored HUNTER data**
  (alerts, IoCs, vulnerabilities, hunt jobs, normalised connector
  records). It never calls Secureworks Taegis, Wazuh, OpenVAS,
  CrowdStrike, or Elasticsearch live during a chat turn.

## Configuration

Add to `.env` (see [`.env.example`](../.env.example) for the full
block):

```
GROQ_ENABLED=true
GROQ_API_KEY=<your-groq-api-key>
GROQ_API_BASE_URL=https://api.groq.com/openai/v1
GROQ_MODEL=llama-3.3-70b-versatile
GROQ_TIMEOUT_SECONDS=60
GROQ_MAX_TOKENS=1024
GROQ_TEMPERATURE=0.2
```

When `GROQ_ENABLED=false` or `GROQ_API_KEY` is missing, the chat
endpoint returns the controlled SSE error event below; no Ollama
fallback is attempted.

## API

All routes are mounted under `/hunter/chat` and require an
`admin_soc` JWT.

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/hunter/chat/stream` | Stream an assistant response via SSE |
| `GET` | `/hunter/chat/conversations` | List the caller's conversations |
| `GET` | `/hunter/chat/conversations/{id}` | Full transcript for one conversation |
| `DELETE` | `/hunter/chat/conversations/{id}` | Hard-delete a conversation |
| `POST` | `/hunter/chat/messages/{id}/feedback` | Thumbs-up/down on an assistant turn |

### `POST /hunter/chat/stream`

Request body:

```json
{
  "message": "Explain alert 8fa0... and propose next steps",
  "conversation_id": "f3d6... | null",
  "context_filters": {
    "client_id": "uuid (optional)",
    "severity": "low|medium|high|critical (optional)",
    "time_range": "24h | 7d | 30m | <hours int> (optional)"
  }
}
```

Response is `text/event-stream`. Events:

- `event: meta` — `{ conversation_id, user_message_id, assistant_message_id, model }`
- `event: token` — `{ delta: "<chunk>" }` (repeated)
- `event: done` — `{ latency_ms }` (success only)
- `event: error` — `{ message: "Groq assistant is currently unavailable. Please try again later.", reason: "<internal>" }` (failure only)

Every turn (user and assistant) is persisted into `chat_messages`
even if the analyst disconnects mid-stream. Failed assistant turns
are stored with `error_reason` populated and `content` set to the
user-facing unavailability message; they are not replayed back to
Groq on subsequent turns.

## Multi-session behaviour

Each call without a `conversation_id` creates a new `chat_conversations`
row owned by the calling admin. The frontend widget treats every
browser tab independently — open as many parallel HUNTER Assistant
sessions as needed. Conversations are scoped per user; an admin
cannot see another admin's transcripts.

## Context retrieval

`backend/services/hunter_assistant/context_retrieval.py` scans the
analyst message for CVE IDs, IPs, domains, hashes, and UUIDs, then
joins them with the operator-supplied `context_filters` to query:

- `alerts` (HUNTER correlation alerts)
- `iocs` (deduplicated IoCs)
- `vulnerabilities` and `openvas_findings`
- `secureworks_alerts`, `secureworks_investigations`, `secureworks_entities`
- `internal_telemetry_events` (normalised Wazuh / CrowdStrike / Secureworks events)
- `hunting_jobs`

The result is a single, length-capped context block prefixed to the
system prompt for the turn. No connector HTTP/API calls are issued.

## Files

- [backend/config.py](../backend/config.py) — `GROQ_*` settings
- [backend/services/groq_client.py](../backend/services/groq_client.py) — async Groq client + `GroqUnavailableError`
- [backend/services/hunter_assistant/system_prompt.py](../backend/services/hunter_assistant/system_prompt.py) — HUNTER Assistant persona prompt
- [backend/services/hunter_assistant/context_retrieval.py](../backend/services/hunter_assistant/context_retrieval.py) — stored-data retriever
- [backend/api/routes/hunter_chat.py](../backend/api/routes/hunter_chat.py) — admin-only chat router (stream, history, feedback)
- [backend/models/hunter_chat.py](../backend/models/hunter_chat.py) — `ChatConversation`, `ChatMessage`, `ChatMessageFeedback`
- [backend/db/migrations/versions/20260518_0034_hunter_chat.py](../backend/db/migrations/versions/20260518_0034_hunter_chat.py) — schema migration
- [backend/tests/test_hunter_assistant.py](../backend/tests/test_hunter_assistant.py) — backend tests
- [frontend/src/components/hunter_assistant/HunterAssistantWidget.js](../frontend/src/components/hunter_assistant/HunterAssistantWidget.js) — floating chat widget (mounted in [`AdminLayout.js`](../frontend/src/components/layouts/AdminLayout.js))
- [frontend/src/api/hunterChatApi.js](../frontend/src/api/hunterChatApi.js) — fetch+SSE client

## Failure semantics

A Groq failure (missing key, disabled flag, 429, timeout, connection
error, malformed response) results in a single `event: error` SSE
frame carrying the literal message:

```
Groq assistant is currently unavailable. Please try again later.
```

The internal reason is logged under the `hunter.groq` logger with the
request ID and persisted in `chat_messages.error_reason` for
operational triage. Ollama is **not** consulted.
