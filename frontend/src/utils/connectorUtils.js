// Connector type helpers shared across pages and wizard.

const PUSH_CATEGORIES = ["File Upload", "Webhook", "Syslog"];

export function isPushConnector(template) {
  if (!template) return false;
  return (
    PUSH_CATEGORIES.includes(template.category) ||
    String(template.description || "").startsWith("PUSH-BASED:")
  );
}

export const CONNECTION_MODE_OPTS = [
  { value: "API",           label: "API (direct)" },
  { value: "API_VIA_VPN",   label: "API via VPN tunnel" },
  { value: "VPN",           label: "VPN only" },
  { value: "SYSLOG",        label: "Syslog listener" },
  { value: "WEBHOOK",       label: "Webhook receiver" },
  { value: "FILE_UPLOAD",   label: "File / JSON upload" },
  { value: "MANUAL_IMPORT", label: "Manual import" },
];

export function defaultConnectionMode(template) {
  if (!template) return "API";
  const cat = template.category;
  if (cat === "Syslog")       return "SYSLOG";
  if (cat === "Webhook")      return "WEBHOOK";
  if (cat === "File Upload")  return "FILE_UPLOAD";
  return "API";
}

export const AUTH_TYPES = {
  NO_AUTH:                   "No authentication",
  API_KEY_HEADER:            "API key header",
  BEARER_TOKEN:              "Bearer token",
  BASIC_AUTH:                "Basic auth (username + password)",
  OAUTH2_CLIENT_CREDENTIALS: "OAuth 2.0 client credentials",
  CUSTOM_HEADERS:            "Custom headers",
};

export const DATA_TYPE_OPTS = [
  "alerts", "logs", "assets", "vulnerabilities",
  "investigations", "users", "devices",
  "dns_events", "proxy_events", "firewall_events",
].map((v) => ({ value: v, label: v }));
