import React, { useCallback, useEffect, useRef, useState } from "react";

import { hunterChat } from "../../api/hunterChatApi";
import "./HunterAssistantWidget.css";

const USER_PROMPT = "hunter@platform:~$";
const ASSISTANT_LABEL = "HUNTER:";

function HunterGhostIcon() {
  return (
    <svg
      viewBox="0 0 260 260"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      focusable="false"
    >
      <g
        fill="none"
        stroke="currentColor"
        strokeWidth="11"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path
          d="M78 138
             C 78 82, 180 82, 180 138
             L 180 222
             c 0 5 -6 9 -11 4
             c -7 -8 -18 -8 -25 0
             c -7 8 -18 8 -25 0
             c -7 -8 -18 -8 -25 0
             c -5 5 -12 3 -14 -4
             Z"
        />
        <ellipse cx="150" cy="140" rx="9" ry="11" fill="currentColor" />
        <path d="M98 138 q 9 11 18 0" />
        <path d="M110 168 q 15 16 30 0" />
        <circle cx="36" cy="142" r="26" />
        <path d="M55 161 L 78 184 Q 73 196 60 192" />
      </g>
    </svg>
  );
}

const INITIAL_GREETING = {
  role: "assistant",
  content:
    "Hi, I'm HUNTER. Ask me about an alert, an IoC, a hunt result, " +
    "or paste a finding and I'll help triage it.",
  pending: false,
};

function genId(prefix) {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

function formatTime(ts) {
  if (!ts) return "";
  try {
    const d = new Date(ts);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

export default function HunterAssistantWidget() {
  const [isOpen, setIsOpen] = useState(false);
  const [conversationId, setConversationId] = useState(null);
  const [messages, setMessages] = useState(() => [
    { ...INITIAL_GREETING, ts: Date.now() },
  ]);
  const [draft, setDraft] = useState("");
  const [isStreaming, setIsStreaming] = useState(false);
  const [error, setError] = useState(null);
  const streamRef = useRef(null);
  const scrollRef = useRef(null);

  useEffect(() => {
    if (!scrollRef.current) return;
    scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [messages, isOpen]);

  useEffect(() => () => streamRef.current?.abort(), []);

  const handleNewChat = useCallback(() => {
    streamRef.current?.abort();
    streamRef.current = null;
    setConversationId(null);
    setMessages([{ ...INITIAL_GREETING, ts: Date.now() }]);
    setError(null);
    setIsStreaming(false);
  }, []);

  const submitFeedback = useCallback(async (messageId, rating) => {
    if (!messageId) return;
    try {
      await hunterChat.submitFeedback(messageId, { rating });
      setMessages((prev) =>
        prev.map((m) =>
          m.id === messageId ? { ...m, feedback: rating } : m,
        ),
      );
    } catch (err) {
      // non-fatal — keep the chat usable
    }
  }, []);

  const handleSend = useCallback(() => {
    const trimmed = draft.trim();
    if (!trimmed || isStreaming) return;
    setError(null);
    setDraft("");

    const pendingUserId = genId("u");
    const pendingAssistantId = genId("a");
    const now = Date.now();

    setMessages((prev) => [
      ...prev,
      { id: pendingUserId, role: "user", content: trimmed, ts: now },
      {
        id: pendingAssistantId,
        role: "assistant",
        content: "",
        pending: true,
        ts: now,
      },
    ]);
    setIsStreaming(true);

    streamRef.current = hunterChat.stream(
      { message: trimmed, conversationId },
      {
        onEvent: ({ event, data }) => {
          if (event === "meta") {
            if (data.conversation_id && !conversationId) {
              setConversationId(data.conversation_id);
            }
            if (data.assistant_message_id) {
              setMessages((prev) =>
                prev.map((m) =>
                  m.id === pendingAssistantId
                    ? { ...m, id: data.assistant_message_id }
                    : m,
                ),
              );
            }
            if (data.user_message_id) {
              setMessages((prev) =>
                prev.map((m) =>
                  m.id === pendingUserId
                    ? { ...m, id: data.user_message_id }
                    : m,
                ),
              );
            }
          } else if (event === "token" && typeof data.delta === "string") {
            setMessages((prev) =>
              prev.map((m) =>
                (m.id === pendingAssistantId ||
                  (m.role === "assistant" && m.pending))
                  ? { ...m, content: m.content + data.delta }
                  : m,
              ),
            );
          } else if (event === "done") {
            setMessages((prev) =>
              prev.map((m) =>
                m.pending && m.role === "assistant"
                  ? { ...m, pending: false }
                  : m,
              ),
            );
          } else if (event === "error") {
            const msg = data.message || "HUNTER is currently unavailable.";
            setError(msg);
            setMessages((prev) =>
              prev.map((m) =>
                m.pending && m.role === "assistant"
                  ? {
                      ...m,
                      content: msg,
                      pending: false,
                      isError: true,
                    }
                  : m,
              ),
            );
          }
        },
        onError: () => {
          const msg = "HUNTER connection failed.";
          setError(msg);
          setMessages((prev) =>
            prev.map((m) =>
              m.pending && m.role === "assistant"
                ? {
                    ...m,
                    content: msg,
                    pending: false,
                    isError: true,
                  }
                : m,
            ),
          );
          setIsStreaming(false);
        },
        onClose: () => setIsStreaming(false),
      },
    );
  }, [conversationId, draft, isStreaming]);

  const handleKeyDown = (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      handleSend();
    }
  };

  return (
    <div className="hunter-assistant" data-testid="hunter-assistant">
      {isOpen ? (
        <div className="hunter-assistant__panel" role="dialog" aria-label="HUNTER">
          <header className="hunter-assistant__header">
            <div className="hunter-assistant__title">HUNTER</div>
            <div className="hunter-assistant__actions">
              <button
                type="button"
                onClick={handleNewChat}
                className="hunter-assistant__btn"
              >
                + New
              </button>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                className="hunter-assistant__btn hunter-assistant__btn--close"
                aria-label="Close HUNTER"
              >
                ×
              </button>
            </div>
          </header>

          <div className="hunter-assistant__messages" ref={scrollRef}>
            {messages.map((message, idx) => {
              const isUser = message.role === "user";
              const time = formatTime(message.ts);
              return (
                <div
                  key={message.id || `${message.role}-${idx}`}
                  className={`hunter-line hunter-line--${message.role}${
                    message.isError ? " hunter-line--error" : ""
                  }`}
                >
                  <div className="hunter-line__row">
                    <span className="hunter-line__label">
                      {isUser ? USER_PROMPT : ASSISTANT_LABEL}
                    </span>
                    {time && <span className="hunter-line__time">{time}</span>}
                  </div>
                  <div className="hunter-line__content">
                    {message.isError
                      ? `[error] ${message.content}`
                      : message.content || (message.pending ? "▍" : "")}
                  </div>
                  {!isUser &&
                    message.id &&
                    !message.pending &&
                    !message.isError && (
                      <div className="hunter-line__actions">
                        <button
                          type="button"
                          className={`hunter-line__thumb${
                            message.feedback === "up" ? " is-active" : ""
                          }`}
                          onClick={() => submitFeedback(message.id, "up")}
                          aria-label="Helpful"
                        >
                          ▲
                        </button>
                        <button
                          type="button"
                          className={`hunter-line__thumb${
                            message.feedback === "down" ? " is-active" : ""
                          }`}
                          onClick={() => submitFeedback(message.id, "down")}
                          aria-label="Not helpful"
                        >
                          ▼
                        </button>
                      </div>
                    )}
                </div>
              );
            })}
          </div>

          <div className="hunter-assistant__composer">
            <div className="hunter-assistant__composer-row">
              <span className="hunter-assistant__prompt">{USER_PROMPT}</span>
              <textarea
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                onKeyDown={handleKeyDown}
                placeholder="Type a command or ask HUNTER about an alert, IoC, or hunt..."
                rows={2}
                disabled={isStreaming}
                data-testid="hunter-assistant-input"
              />
              <button
                type="button"
                onClick={handleSend}
                disabled={isStreaming || !draft.trim()}
                className="hunter-assistant__send"
                data-testid="hunter-assistant-send"
              >
                {isStreaming ? "…" : "Send"}
              </button>
            </div>
            <div className="hunter-assistant__hint">
              Enter to send • Shift+Enter for new line
            </div>
          </div>
        </div>
      ) : (
        <button
          type="button"
          className="hunter-assistant__fab"
          onClick={() => setIsOpen(true)}
          aria-label="Open HUNTER"
          data-testid="hunter-assistant-fab"
        >
          <span className="hunter-ghost">
            <span className="hunter-ghost__icon">
              <HunterGhostIcon />
            </span>
            <span className="hunter-ghost__shadow" aria-hidden="true" />
          </span>
        </button>
      )}
    </div>
  );
}
