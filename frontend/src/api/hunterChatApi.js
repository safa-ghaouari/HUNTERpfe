import api, { AUTH_STORAGE_KEY } from "./apiClient";

const STREAM_PATH = "/hunter/chat/stream";

function resolveBaseUrl() {
  // axios stores the resolved base URL on the instance; reuse it so the
  // streaming fetch hits exactly the same origin as the rest of the API.
  return api.defaults?.baseURL || process.env.REACT_APP_API_URL || "/api";
}

function readToken() {
  try {
    const raw = window.localStorage.getItem(AUTH_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw)?.token || null;
  } catch {
    return null;
  }
}

function joinUrl(base, path) {
  if (!base) return path;
  return `${base.replace(/\/+$/, "")}${path}`;
}

function parseSseEvent(rawBlock) {
  const lines = rawBlock.split(/\r?\n/);
  let eventName = "message";
  const dataLines = [];
  for (const line of lines) {
    if (line.startsWith("event:")) {
      eventName = line.slice(6).trim();
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).replace(/^ /, ""));
    }
  }
  if (dataLines.length === 0) return null;
  const dataString = dataLines.join("\n");
  let parsed = null;
  try {
    parsed = JSON.parse(dataString);
  } catch {
    parsed = { raw: dataString };
  }
  return { event: eventName, data: parsed };
}

export const hunterChat = {
  listConversations: () => api.get("/hunter/chat/conversations"),
  getConversation: (id) => api.get(`/hunter/chat/conversations/${id}`),
  deleteConversation: (id) => api.delete(`/hunter/chat/conversations/${id}`),
  submitFeedback: (messageId, payload) =>
    api.post(`/hunter/chat/messages/${messageId}/feedback`, payload),

  /**
   * Open an SSE stream to /hunter/chat/stream and dispatch parsed events
   * to the supplied handlers. Returns an AbortController so the caller
   * can cancel the request.
   */
  stream({ message, conversationId, contextFilters }, handlers) {
    const controller = new AbortController();
    const url = joinUrl(resolveBaseUrl(), STREAM_PATH);
    const token = readToken();
    const headers = { "Content-Type": "application/json", Accept: "text/event-stream" };
    if (token) headers.Authorization = `Bearer ${token}`;

    const body = JSON.stringify({
      message,
      conversation_id: conversationId || null,
      context_filters: contextFilters || null,
    });

    (async () => {
      let response;
      try {
        response = await fetch(url, {
          method: "POST",
          headers,
          body,
          signal: controller.signal,
        });
      } catch (err) {
        if (err.name !== "AbortError") handlers.onError?.(err);
        return;
      }

      if (!response.ok || !response.body) {
        handlers.onError?.(new Error(`HTTP ${response.status}`));
        return;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let separatorIndex;
          while ((separatorIndex = buffer.indexOf("\n\n")) !== -1) {
            const rawBlock = buffer.slice(0, separatorIndex);
            buffer = buffer.slice(separatorIndex + 2);
            const event = parseSseEvent(rawBlock);
            if (!event) continue;
            handlers.onEvent?.(event);
          }
        }
      } catch (err) {
        if (err.name !== "AbortError") handlers.onError?.(err);
      } finally {
        handlers.onClose?.();
      }
    })();

    return controller;
  },
};

export default hunterChat;
