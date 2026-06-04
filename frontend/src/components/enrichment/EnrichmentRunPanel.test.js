import React from "react";
import { createRoot } from "react-dom/client";
import { act } from "react-dom/test-utils";

const mockListCorrelationEnrichment = jest.fn();
const mockRunCorrelationEnrichment = jest.fn();

jest.mock("../../api/enrichmentApi", () => ({
  enrichment: {
    listAlertEnrichment: jest.fn(),
    runAlertEnrichment: jest.fn(),
    listCorrelationEnrichment: (...args) => mockListCorrelationEnrichment(...args),
    runCorrelationEnrichment: (...args) => mockRunCorrelationEnrichment(...args),
    listResults: jest.fn(),
    run: jest.fn(),
  },
}));

jest.mock("../PortalShell", () => ({
  EmptyState: ({ label, detail }) => <div>{label} {detail}</div>,
  FormField: ({ children }) => <div>{children}</div>,
  FormInput: () => <input />,
  FormSelect: () => <select />,
  LoadingState: ({ label = "Loading..." }) => <div>{label}</div>,
  Panel: ({ children }) => <section>{children}</section>,
  StatusPill: ({ children }) => <span>{children}</span>,
  useToast: () => jest.fn(),
}));

import EnrichmentRunPanel from "./EnrichmentRunPanel";

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

describe("EnrichmentRunPanel", () => {
  let container;
  let root;

  beforeEach(() => {
    jest.clearAllMocks();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
  });

  async function settle() {
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
  }

  it("automatically enriches a correlation with no existing results", async () => {
    mockListCorrelationEnrichment.mockResolvedValue({ data: [] });
    mockRunCorrelationEnrichment.mockResolvedValue({
      data: {
        results: [{
          id: "result-1",
          observable_type: "ip",
          observable_value: "8.8.8.8",
          provider: "VirusTotal",
          status: "success",
          result: {
            signal_types: ["impossible_travel"],
            observed_ips: ["8.8.8.8"],
            recommendation: "Review account sessions.",
          },
        }],
      },
    });

    await act(async () => {
      root.render(<EnrichmentRunPanel entityType="correlation" entityId="correlation-1" />);
    });
    await settle();

    expect(mockListCorrelationEnrichment).toHaveBeenCalledWith("correlation-1");
    expect(mockRunCorrelationEnrichment).toHaveBeenCalledTimes(1);
    expect(mockRunCorrelationEnrichment).toHaveBeenCalledWith("correlation-1", {});
    expect(container.textContent).toContain("8.8.8.8");
    expect(container.textContent).toContain("Signals: impossible travel");
    expect(container.textContent).toContain("Recommendation: Review account sessions.");
  });

  it("shows why automatic enrichment is unavailable for unsupported findings", async () => {
    mockListCorrelationEnrichment.mockResolvedValue({ data: [] });
    mockRunCorrelationEnrichment.mockRejectedValue({
      response: { data: { detail: "Unsupported observable type: identity_compromise" } },
    });

    await act(async () => {
      root.render(<EnrichmentRunPanel entityType="correlation" entityId="correlation-2" />);
    });
    await settle();

    expect(container.textContent).toContain("Unsupported observable type: identity_compromise");
  });
});
