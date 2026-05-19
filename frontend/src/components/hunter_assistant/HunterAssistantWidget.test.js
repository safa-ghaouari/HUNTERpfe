import React from "react";
import { createRoot } from "react-dom/client";
import { act } from "react-dom/test-utils";

const mockStream = jest.fn();
const mockSubmitFeedback = jest.fn(() => Promise.resolve({ data: {} }));

jest.mock("../../api/hunterChatApi", () => ({
  __esModule: true,
  hunterChat: {
    stream: (...args) => mockStream(...args),
    submitFeedback: (...args) => mockSubmitFeedback(...args),
    listConversations: jest.fn(),
    getConversation: jest.fn(),
    deleteConversation: jest.fn(),
  },
  default: {
    stream: (...args) => mockStream(...args),
    submitFeedback: (...args) => mockSubmitFeedback(...args),
    listConversations: jest.fn(),
    getConversation: jest.fn(),
    deleteConversation: jest.fn(),
  },
}));

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

import HunterAssistantWidget from "./HunterAssistantWidget";

describe("HunterAssistantWidget", () => {
  let container;
  let root;

  beforeEach(() => {
    mockStream.mockReset();
    mockSubmitFeedback.mockClear();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => {
      root.unmount();
    });
    container.remove();
  });

  function render() {
    act(() => {
      root.render(<HunterAssistantWidget />);
    });
  }

  function openPanel() {
    render();
    const fab = container.querySelector('[data-testid="hunter-assistant-fab"]');
    act(() => {
      fab.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });
  }

  test("renders the FAB while closed and reveals the panel on click", () => {
    render();
    expect(container.querySelector('[data-testid="hunter-assistant-fab"]')).not.toBeNull();
    openPanel();
    expect(container.querySelector('[data-testid="hunter-assistant-input"]')).not.toBeNull();
  });

  test("sending a message invokes the stream and renders streamed tokens", () => {
    let capturedHandlers = null;
    mockStream.mockImplementation((_payload, handlers) => {
      capturedHandlers = handlers;
      return { abort: jest.fn() };
    });

    openPanel();

    const textarea = container.querySelector('[data-testid="hunter-assistant-input"]');
    const send = container.querySelector('[data-testid="hunter-assistant-send"]');

    act(() => {
      const setter = Object.getOwnPropertyDescriptor(
        window.HTMLTextAreaElement.prototype,
        "value",
      ).set;
      setter.call(textarea, "what is CVE-2024-1234");
      textarea.dispatchEvent(new Event("input", { bubbles: true }));
    });

    act(() => {
      send.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    expect(mockStream).toHaveBeenCalledTimes(1);
    const callArgs = mockStream.mock.calls[0][0];
    expect(callArgs.message).toBe("what is CVE-2024-1234");
    expect(callArgs.conversationId).toBeNull();

    act(() => {
      capturedHandlers.onEvent({
        event: "meta",
        data: {
          conversation_id: "conv-1",
          user_message_id: "u-1",
          assistant_message_id: "a-1",
          model: "llama-3.3-70b-versatile",
        },
      });
      capturedHandlers.onEvent({ event: "token", data: { delta: "Hel" } });
      capturedHandlers.onEvent({ event: "token", data: { delta: "lo" } });
      capturedHandlers.onEvent({ event: "done", data: { latency_ms: 100 } });
      capturedHandlers.onClose();
    });

    expect(container.textContent).toContain("Hello");
  });

  test("error event surfaces the controlled unavailability message", () => {
    let capturedHandlers = null;
    mockStream.mockImplementation((_payload, handlers) => {
      capturedHandlers = handlers;
      return { abort: jest.fn() };
    });

    openPanel();
    const textarea = container.querySelector('[data-testid="hunter-assistant-input"]');
    const send = container.querySelector('[data-testid="hunter-assistant-send"]');
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(
        window.HTMLTextAreaElement.prototype,
        "value",
      ).set;
      setter.call(textarea, "hi");
      textarea.dispatchEvent(new Event("input", { bubbles: true }));
    });
    act(() => {
      send.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    act(() => {
      capturedHandlers.onEvent({
        event: "error",
        data: {
          message: "Groq assistant is currently unavailable. Please try again later.",
          reason: "rate_limited",
        },
      });
      capturedHandlers.onClose();
    });

    expect(container.textContent).toContain(
      "Groq assistant is currently unavailable. Please try again later.",
    );
  });
});
