import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";

import { platform } from "../api";

const ToastCtx = createContext(null);
const PortalUiCtx = createContext(null);

const TWEAK_STORAGE_KEY = "hunter-portal-tweaks";
const TWEAK_DEFAULTS = {
  accentColor: "#0dbab5",
  sidebarWidth: 232,
  compactMode: false,
};
const ACCENT_SWATCHES = ["#0dbab5", "#2f7df6", "#7255d7", "#dd8b12", "#d62d51"];

const GROUP_LABELS = {
  main: "Main",
  operations: "Operations",
  intelligence: "Intelligence",
  system: "System",
  settings: "Settings",
};

const ICON_PATHS = {
  dashboard: "M3 11.5 12 4l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z",
  launch: "M13 2L3 14h7l-1 8 12-14h-7l1-6z",
  clients: [
    "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2",
    "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8",
    "M22 21v-2a4 4 0 0 0-3-3.86",
    "M16 3.13a4 4 0 0 1 0 7.75",
  ],
  sources: "M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 0c2.6 2.3 4 5.7 4 10s-1.4 7.7-4 10c-2.6-2.3-4-5.7-4-10s1.4-7.7 4-10zM2 12h20",
  collections: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3",
  jobs: "M22 12h-4l-3 8-4-16-3 8H2",
  iocs: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
  alerts: [
    "M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9",
    "M13.73 21a2 2 0 0 1-3.46 0",
  ],
  reports: [
    "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z",
    "M14 2v6h6",
    "M16 13H8",
    "M16 17H8",
    "M10 9H8",
  ],
  platform: ["M4 6h16", "M4 12h16", "M4 18h16", "M8 4v4", "M16 10v4", "M12 16v4"],
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm7.4 0a1.7 1.7 0 0 0 .34 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.82-.34 1.7 1.7 0 0 0-1 1.52V21a2 2 0 1 1-4 0v-.09a1.7 1.7 0 0 0-1-1.52 1.7 1.7 0 0 0-1.82.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.6 9a1.7 1.7 0 0 0-.34-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1 1.51 1.7 1.7 0 0 0 1.82-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9a1.7 1.7 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1z",
  search: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", "m21 21-4.35-4.35"],
  bell: [
    "M15 17h5l-1.4-1.4A2 2 0 0 1 18 14.2V11a6 6 0 1 0-12 0v3.2a2 2 0 0 1-.6 1.4L4 17h5",
    "M10 21a2 2 0 0 0 4 0",
  ],
  logout: ["M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4", "M16 17l5-5-5-5", "M21 12H9"],
  sun: [
    "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10z",
    "M12 1v2",
    "M12 21v2",
    "m4.22 4.22 1.42 1.42",
    "m18.36 18.36 1.42 1.42",
    "M1 12h2",
    "M21 12h2",
    "m4.22 19.78 1.42-1.42",
    "m18.36 5.64 1.42-1.42",
  ],
  moon: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z",
};

function safeParse(value, fallback) {
  try {
    return value ? JSON.parse(value) : fallback;
  } catch {
    return fallback;
  }
}

function hexToRgb(hex) {
  const normalized = hex.replace("#", "");
  if (normalized.length !== 6) {
    return null;
  }
  return {
    r: parseInt(normalized.slice(0, 2), 16),
    g: parseInt(normalized.slice(2, 4), 16),
    b: parseInt(normalized.slice(4, 6), 16),
  };
}

function hexToRgba(hex, alpha) {
  const rgb = hexToRgb(hex);
  if (!rgb) {
    return hex;
  }
  return `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${alpha})`;
}

export function Icon({ name, size = 16, color = "currentColor" }) {
  const path = ICON_PATHS[name];
  if (!path) {
    return null;
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {Array.isArray(path) ? path.map((d) => <path key={d} d={d} />) : <path d={path} />}
    </svg>
  );
}

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);

  const add = useCallback((message, type = "info") => {
    const id = Date.now() + Math.random();
    setToasts((current) => [...current, { id, message, type }]);
    setTimeout(() => {
      setToasts((current) => current.filter((toast) => toast.id !== id));
    }, 4000);
  }, []);

  return (
    <ToastCtx.Provider value={add}>
      {children}
      <div className="toast-container">
        {toasts.map((toast) => (
          <div key={toast.id} className={`toast toast--${toast.type}`}>
            {toast.message}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  return useContext(ToastCtx);
}

export function usePortalUi() {
  return useContext(PortalUiCtx) || { tweaks: TWEAK_DEFAULTS, setTweaks: () => {}, theme: "dark", setTheme: () => {} };
}

export function Modal({ title, subtitle, onClose, size = "md", children }) {
  useEffect(() => {
    const handleKeyDown = (event) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [onClose]);

  return createPortal(
    <div className="modal-overlay" onMouseDown={onClose}>
      <div className={`modal modal--${size}`} onMouseDown={(event) => event.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2 className="modal-title">{title}</h2>
            {subtitle ? <p className="modal-subtitle">{subtitle}</p> : null}
          </div>
          <button className="modal-close" onClick={onClose} aria-label="Close dialog">
            x
          </button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>,
    document.body
  );
}

export function Drawer({ title, onClose, children }) {
  useEffect(() => {
    const handleKeyDown = (event) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [onClose]);

  return createPortal(
    <div className="drawer-overlay" onMouseDown={onClose}>
      <div className="drawer" onMouseDown={(event) => event.stopPropagation()}>
        <div className="drawer-header">
          <h2 className="drawer-title">{title}</h2>
          <button className="modal-close" onClick={onClose} aria-label="Close drawer">
            x
          </button>
        </div>
        <div className="drawer-body">{children}</div>
      </div>
    </div>,
    document.body
  );
}

export function ConfirmDialog({ title, message, onConfirm, onCancel, danger }) {
  return (
    <Modal title={title} onClose={onCancel} size="sm">
      <p className="confirm-message">{message}</p>
      <div className="modal-footer">
        <button className="portal-button portal-button--secondary" onClick={onCancel}>
          Cancel
        </button>
        <button
          className={`portal-button ${danger ? "portal-button--danger" : "portal-button--primary"}`}
          onClick={onConfirm}
        >
          Confirm
        </button>
      </div>
    </Modal>
  );
}

export function FormField({ label, required, error, hint, children }) {
  return (
    <div className="form-field">
      {label ? (
        <label className="form-label">
          {label}
          {required ? <span className="form-required"> *</span> : null}
        </label>
      ) : null}
      {children}
      {hint ? <div className="form-hint">{hint}</div> : null}
      {error ? <div className="form-error">{error}</div> : null}
    </div>
  );
}

export function FormInput({ value, onChange, placeholder, type = "text", disabled }) {
  return (
    <input
      className="form-input"
      type={type}
      value={value ?? ""}
      onChange={(event) => onChange(event.target.value)}
      placeholder={placeholder}
      disabled={disabled}
    />
  );
}

export function FormSelect({ value, onChange, options, placeholder }) {
  return (
    <select className="form-select" value={value ?? ""} onChange={(event) => onChange(event.target.value)}>
      {placeholder ? <option value="">{placeholder}</option> : null}
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

export function FormTextarea({ value, onChange, placeholder, rows = 4 }) {
  return (
    <textarea
      className="form-textarea"
      value={value ?? ""}
      onChange={(event) => onChange(event.target.value)}
      placeholder={placeholder}
      rows={rows}
    />
  );
}

export function Pagination({ total, page, perPage, onChange }) {
  const totalPages = Math.ceil(total / perPage);
  if (totalPages <= 1) {
    return null;
  }

  const pages = [];
  for (let index = 1; index <= totalPages; index += 1) {
    if (index === 1 || index === totalPages || (index >= page - 2 && index <= page + 2)) {
      if (pages.length && pages[pages.length - 1] !== "..." && index > pages[pages.length - 1] + 1) {
        pages.push("...");
      }
      pages.push(index);
    }
  }

  return (
    <div className="pagination">
      <button className="pagination__btn" disabled={page <= 1} onClick={() => onChange(page - 1)}>
        {"<-"}
      </button>
      {pages.map((pageNumber, index) =>
        pageNumber === "..."
          ? <span key={`ellipsis-${index}`} className="pagination__ellipsis">...</span>
          : (
            <button
              key={pageNumber}
              className={`pagination__btn${pageNumber === page ? " pagination__btn--active" : ""}`}
              onClick={() => onChange(pageNumber)}
            >
              {pageNumber}
            </button>
          )
      )}
      <button className="pagination__btn" disabled={page >= totalPages} onClick={() => onChange(page + 1)}>
        {"->"}
      </button>
      <span className="pagination__info">{total} total</span>
    </div>
  );
}

export function SearchBar({ value, onChange, placeholder = "Search..." }) {
  return (
    <div className="search-wrap">
      <span className="search-icon">
        <Icon name="search" size={14} color="currentColor" />
      </span>
      <input
        className="search-input"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
      />
      {value ? (
        <button className="search-clear" onClick={() => onChange("")} aria-label="Clear search">
          x
        </button>
      ) : null}
    </div>
  );
}

export function ActionMenu({ actions }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    if (!open) {
      return undefined;
    }

    const handleMouseDown = (event) => {
      if (ref.current && !ref.current.contains(event.target)) {
        setOpen(false);
      }
    };

    document.addEventListener("mousedown", handleMouseDown);
    return () => document.removeEventListener("mousedown", handleMouseDown);
  }, [open]);

  return (
    <div className="action-menu" ref={ref}>
      <button
        className="action-menu__trigger"
        onClick={() => setOpen((current) => !current)}
        aria-label="Open row actions"
      >
        ...
      </button>
      {open ? (
        <div className="action-menu__dropdown">
          {actions.map((action, index) =>
            action === "divider"
              ? <div key={`divider-${index}`} className="action-menu__divider" />
              : (
                <button
                  key={`${action.label}-${index}`}
                  className={`action-menu__item${action.danger ? " action-menu__item--danger" : ""}`}
                  onClick={() => {
                    setOpen(false);
                    action.onClick();
                  }}
                  disabled={action.disabled}
                >
                  {action.label}
                </button>
              )
          )}
        </div>
      ) : null}
    </div>
  );
}

export function DetailRow({ label, value, mono }) {
  return (
    <div className="detail-row">
      <span className="detail-label">{label}</span>
      <span className={`detail-value${mono ? " detail-value--mono" : ""}`}>{value ?? "-"}</span>
    </div>
  );
}

export function FilterSelect({ value, onChange, options, placeholder }) {
  return (
    <select className="filter-select" value={value ?? ""} onChange={(event) => onChange(event.target.value || null)}>
      <option value="">{placeholder}</option>
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

export function PortalPageHeader({ eyebrow, title, subtitle, actions }) {
  return (
    <div className="portal-page-header">
      <div>
        {eyebrow ? <div className="portal-eyebrow">{eyebrow}</div> : null}
        <h1>{title}</h1>
        {subtitle ? <p>{subtitle}</p> : null}
      </div>
      {actions ? <div className="portal-page-actions">{actions}</div> : null}
    </div>
  );
}

export function StatCard({ label, value, tone = "teal", detail }) {
  return (
    <div className={`stat-card stat-card--${tone}`}>
      <div className="stat-card__label">{label}</div>
      <div className="stat-card__value">{value}</div>
      {detail ? <div className="stat-card__detail">{detail}</div> : null}
    </div>
  );
}

export function Panel({ title, subtitle, actions, children, flush }) {
  return (
    <section className="panel">
      {title || subtitle || actions ? (
        <div className="panel__header">
          <div>
            {title ? <h2>{title}</h2> : null}
            {subtitle ? <p>{subtitle}</p> : null}
          </div>
          {actions ? <div className="panel__actions">{actions}</div> : null}
        </div>
      ) : null}
      <div className={flush ? "panel__body--flush" : "panel__body"}>{children}</div>
    </section>
  );
}

export function StatusPill({ children, tone = "neutral" }) {
  return <span className={`status-pill status-pill--${tone}`}>{children}</span>;
}

export function LoadingState({ label = "Loading..." }) {
  return (
    <div className="empty-state">
      <div className="empty-state__spinner" />
      <div>{label}</div>
    </div>
  );
}

export function ErrorState({ label, detail, onRetry }) {
  return (
    <div className="empty-state empty-state--error">
      <div className="empty-state__icon">!</div>
      <div>{label}</div>
      {detail ? <div className="empty-state__detail">{detail}</div> : null}
      {onRetry ? (
        <button className="portal-button portal-button--secondary" onClick={onRetry}>
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function EmptyState({ label, detail }) {
  return (
    <div className="empty-state">
      <div>{label}</div>
      {detail ? <div className="empty-state__detail">{detail}</div> : null}
    </div>
  );
}

export function DataTable({ columns, rows, rowKey, onRowClick }) {
  return (
    <div className="data-table-wrap">
      <table className={`data-table${onRowClick ? " data-table--clickable" : ""}`}>
        <thead>
          <tr>{columns.map((column) => <th key={column.key}>{column.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr
              key={typeof rowKey === "function" ? rowKey(row) : row[rowKey] ?? index}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
            >
              {columns.map((column) => (
                <td key={column.key}>
                  {column.render ? column.render(row[column.key], row) : row[column.key] ?? "-"}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function getInitials(value) {
  if (!value) {
    return "HU";
  }

  const [local] = value.split("@");
  const parts = local.split(/[._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return local.slice(0, 2).toUpperCase();
}

function getDisplayName(user) {
  if (!user?.email) {
    return "HUNTER User";
  }

  const [local] = user.email.split("@");
  return local
    .split(/[._-]+/)
    .filter(Boolean)
    .map((token) => token.charAt(0).toUpperCase() + token.slice(1))
    .join(" ");
}

function groupItems(items) {
  return items.reduce((groups, item) => {
    const section = item.section || "main";
    if (!groups[section]) {
      groups[section] = [];
    }
    groups[section].push(item);
    return groups;
  }, {});
}

export default function PortalShell({ title, subtitle, role, user, items, activeKey, onNavigate, onLogout, children }) {
  const navigate = useNavigate();
  const [theme, setTheme] = useState(() => window.localStorage.getItem("hunter-theme") || "dark");
  const [tweaks, setTweaks] = useState(() => ({
    ...TWEAK_DEFAULTS,
    ...safeParse(window.localStorage.getItem(TWEAK_STORAGE_KEY), TWEAK_DEFAULTS),
  }));
  const [showTweaks, setShowTweaks] = useState(false);
  const [tweaksCollapsed, setTweaksCollapsed] = useState(false);
  const [serviceDots, setServiceDots] = useState([]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    window.localStorage.setItem("hunter-theme", theme);
  }, [theme]);

  useEffect(() => {
    window.localStorage.setItem(TWEAK_STORAGE_KEY, JSON.stringify(tweaks));
    document.documentElement.style.setProperty("--sidebar-w", `${tweaks.sidebarWidth}px`);
    document.documentElement.style.setProperty("--teal", tweaks.accentColor);
    document.documentElement.style.setProperty("--teal-soft", hexToRgba(tweaks.accentColor, 0.12));
    document.documentElement.style.setProperty("--teal-glow", hexToRgba(tweaks.accentColor, 0.25));
    document.documentElement.setAttribute("data-compact", tweaks.compactMode ? "1" : "0");
  }, [tweaks]);

  const activeItem = useMemo(
    () => items.find((item) => item.key === activeKey) ?? items[0],
    [activeKey, items]
  );
  const groupedItems = useMemo(() => groupItems(items), [items]);
  const userName = useMemo(() => getDisplayName(user), [user]);
  const initials = useMemo(() => getInitials(user?.email), [user]);
  const roleLabel = role === "admin_soc" ? "SOC Admin" : "Client Portal";
  const portalUi = useMemo(() => ({
    theme,
    setTheme,
    tweaks,
    setTweaks,
    showTweaks,
    setShowTweaks,
  }), [showTweaks, theme, tweaks]);

  useEffect(() => {
    let cancelled = false;

    const loadStatus = () => {
      platform.status(role)
        .then((response) => {
          if (!cancelled) {
            setServiceDots(response.data.services || []);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setServiceDots([{ label: "API", tone: "err", detail: "Status endpoint unavailable" }]);
          }
        });
    };

    loadStatus();
    const timer = window.setInterval(loadStatus, 30000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [role]);

  // ── Bell panel: notifications (report published, critical events) + open alerts ─
  const [openAlerts, setOpenAlerts] = useState([]);
  const [notifs, setNotifs] = useState([]);
  const [bellOpen, setBellOpen] = useState(false);
  const bellRef = useRef(null);

  useEffect(() => {
    let cancelled = false;

    function loadBell() {
      import("../api/alertsApi")
        .then((m) => (role === "admin_soc"
          ? m.alerts.list({ status: "open", limit: 200 })
          : m.alerts.clientList({ status: "open", limit: 200 })))
        .then((r) => { if (!cancelled) setOpenAlerts(r.data || []); })
        .catch(() => { if (!cancelled) setOpenAlerts([]); });

      import("../api/notificationsApi")
        .then((m) => m.notifications.list())
        .then((r) => { if (!cancelled) setNotifs(r.data || []); })
        .catch(() => { if (!cancelled) setNotifs([]); });
    }

    loadBell();
    const timer = window.setInterval(loadBell, 30000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [role]);

  useEffect(() => {
    if (!bellOpen) return undefined;
    function onDocClick(e) {
      if (bellRef.current && !bellRef.current.contains(e.target)) setBellOpen(false);
    }
    function onKey(e) { if (e.key === "Escape") setBellOpen(false); }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [bellOpen]);

  const openAlertCount = openAlerts.length;

  // Unified bell feed: notifications (report published, hunt/critical events)
  // first, then open alerts — newest first. Notifications carry their own
  // severity; alerts use their severity.
  const bellItems = [
    ...notifs.map((n) => ({
      id: `n-${n.id}`,
      kind: "notification",
      title: n.title || "Notification",
      severity: n.severity || "info",
      ts: n.created_at,
      unread: !n.is_read,
      to: n.type === "report" ? "reports" : "alerts",
    })),
    ...openAlerts.map((a) => ({
      id: `a-${a.id}`,
      kind: "alert",
      alertId: a.id,
      title: a.title || "Untitled alert",
      severity: a.severity,
      ts: a.created_at,
      unread: false,
    })),
  ].sort((x, y) => new Date(y.ts || 0) - new Date(x.ts || 0));

  const bellUnreadCount = notifs.filter((n) => !n.is_read).length;

  const updateTweak = (key, value) => {
    setTweaks((current) => ({ ...current, [key]: value }));
  };

  return (
    <PortalUiCtx.Provider value={portalUi}>
        <div className="portal-shell">
          <aside className="portal-sidebar">
            <div className="portal-brand">
              <img className="portal-brand__mark" src="/logo.png" alt="HUNTER" />
              <div>
                <div className="portal-brand__title">HUNTER</div>
                <div className="portal-brand__subtitle">Threat Intelligence Operations</div>
              </div>
            </div>

            <div className="portal-role-badge">{roleLabel}</div>

            <nav className="portal-nav">
              {Object.entries(groupedItems).map(([section, sectionItems]) => (
                <div key={section}>
                  <div className="portal-nav__section">{GROUP_LABELS[section] || section}</div>
                  {sectionItems.map((item) => (
                    <button
                      key={item.key}
                      className={`portal-nav__item${item.key === activeKey ? " is-active" : ""}`}
                      onClick={() => onNavigate(item.key)}
                    >
                      <span className="portal-nav__icon">
                        <Icon
                          name={item.icon || item.key}
                          size={15}
                          color={item.key === activeKey ? "var(--teal)" : "currentColor"}
                        />
                      </span>
                      <span className="portal-nav__label">{item.label}</span>
                      {item.badge != null ? (
                        <span className={`portal-nav__badge tone-${item.badgeTone || "neutral"}`}>
                          {item.badge}
                        </span>
                      ) : null}
                    </button>
                  ))}
                </div>
              ))}
            </nav>

            <div className="portal-sidebar__footer">
              <button
                className="portal-theme-toggle"
                onClick={() => setTheme((current) => (current === "light" ? "dark" : "light"))}
              >
                <span style={{ display: "flex", alignItems: "center", gap: ".45rem" }}>
                  <Icon name={theme === "light" ? "sun" : "moon"} size={14} color="var(--teal)" />
                  <span>{theme === "light" ? "Light mode" : "Dark mode"}</span>
                </span>
                <span className={`portal-theme-toggle__knob${theme === "dark" ? " is-dark" : ""}`} />
              </button>

              <div className="portal-user-card">
                <div className="portal-user-card__avatar">{initials}</div>
                <div className="portal-user-card__content">
                  <div className="portal-user-card__name">{userName}</div>
                  <div className="portal-user-card__meta">{user?.email || subtitle}</div>
                </div>
                <button className="portal-logout" onClick={onLogout} title="Sign out" aria-label="Sign out">
                  <Icon name="logout" size={14} color="currentColor" />
                </button>
              </div>
            </div>
          </aside>

          <main className="portal-main">
            <header className="portal-topbar">
              <div className="topbar-breadcrumb">
                <span>{title}</span>
                <span className="topbar-breadcrumb__sep">/</span>
                <span className="topbar-breadcrumb__current">{activeItem?.label || "Overview"}</span>
              </div>

              <div className="topbar-right">
                <div ref={bellRef} style={{ position: "relative" }}>
                  <button
                    className="topbar-bell"
                    type="button"
                    aria-label={openAlertCount > 0 ? `${openAlertCount} open alerts` : "No open alerts"}
                    onClick={() => setBellOpen((o) => !o)}
                    title={openAlertCount > 0 ? `${openAlertCount} open alert${openAlertCount === 1 ? "" : "s"}` : "No open alerts"}
                  >
                    <Icon name="bell" size={15} color="currentColor" />
                    {(bellUnreadCount > 0 || bellItems.length > 0) && <span className="topbar-bell__dot" />}
                  </button>
                  {bellOpen && (
                    <div
                      role="dialog"
                      aria-label="Open alerts"
                      style={{
                        position: "absolute", top: "calc(100% + 8px)", right: 0, zIndex: 1000,
                        width: 380, maxHeight: 480,
                        background: "var(--bg-card)", border: "1px solid var(--border-md)",
                        borderRadius: 10, boxShadow: "0 12px 36px rgba(0,0,0,0.45)",
                        display: "flex", flexDirection: "column",
                      }}
                    >
                      <div style={{
                        padding: ".85rem 1rem", borderBottom: "1px solid var(--border)",
                        display: "flex", alignItems: "center", justifyContent: "space-between",
                      }}>
                        <div style={{ fontSize: ".88rem", fontWeight: 700, color: "var(--text-1)" }}>
                          Notifications
                        </div>
                        <div style={{ fontSize: ".75rem", color: "var(--text-2)" }}>
                          {bellItems.length === 0
                            ? "Nothing new"
                            : `${notifs.length} notification${notifs.length === 1 ? "" : "s"} · ${openAlertCount} open alert${openAlertCount === 1 ? "" : "s"}`}
                        </div>
                      </div>

                      <div style={{ overflowY: "auto", flex: 1 }}>
                        {bellItems.length === 0 ? (
                          <div style={{
                            padding: "1.75rem 1rem", textAlign: "center",
                            fontSize: ".82rem", color: "var(--text-3)",
                          }}>
                            Nothing new right now.
                          </div>
                        ) : (
                          bellItems.slice(0, 12).map((item) => {
                            const sevColor = item.severity === "critical" ? "#ff4d72"
                              : item.severity === "high"   ? "#ff8c3c"
                              : item.severity === "medium" ? "#ffb84d"
                              : item.severity === "low"    ? "#00d4a0"
                              :                              "#4d94ff";
                            return (
                              <button
                                key={item.id}
                                type="button"
                                onClick={() => {
                                  setBellOpen(false);
                                  const base = role === "admin_soc" ? "/admin" : "/client";
                                  if (item.kind === "alert") {
                                    navigate(`${base}/alerts/${item.alertId}`);
                                  } else if (typeof onNavigate === "function") {
                                    onNavigate(item.to || "alerts");
                                  }
                                }}
                                style={{
                                  display: "block", width: "100%", textAlign: "left",
                                  padding: ".7rem 1rem", border: "none",
                                  background: item.unread ? "rgba(77,148,255,0.06)" : "transparent",
                                  cursor: "pointer",
                                  borderBottom: "1px solid var(--border)",
                                  transition: "background .1s",
                                }}
                                onMouseEnter={(e) => e.currentTarget.style.background = "var(--surface-2)"}
                                onMouseLeave={(e) => e.currentTarget.style.background = item.unread ? "rgba(77,148,255,0.06)" : "transparent"}
                              >
                                <div style={{ display: "flex", alignItems: "flex-start", gap: ".55rem" }}>
                                  <span style={{
                                    flexShrink: 0, marginTop: ".25rem",
                                    width: 6, height: 6, borderRadius: "50%",
                                    background: sevColor,
                                  }} />
                                  <div style={{ minWidth: 0, flex: 1 }}>
                                    <div style={{
                                      fontSize: ".82rem", fontWeight: 600, color: "var(--text-1)",
                                      overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                                    }}>
                                      {item.title}
                                    </div>
                                    <div style={{
                                      fontSize: ".7rem", color: "var(--text-2)", marginTop: ".15rem",
                                      display: "flex", gap: ".55rem", alignItems: "center",
                                    }}>
                                      <span style={{
                                        fontWeight: 700, color: sevColor, textTransform: "uppercase",
                                        letterSpacing: ".04em",
                                      }}>
                                        {item.kind === "notification" ? "NOTICE" : item.severity}
                                      </span>
                                      <span>•</span>
                                      <span>{item.ts ? new Date(item.ts).toLocaleString() : ""}</span>
                                    </div>
                                  </div>
                                </div>
                              </button>
                            );
                          })
                        )}
                      </div>

                      <button
                        type="button"
                        onClick={() => {
                          setBellOpen(false);
                          if (typeof onNavigate === "function") onNavigate("alerts");
                        }}
                        style={{
                          padding: ".7rem 1rem", border: "none",
                          borderTop: "1px solid var(--border)",
                          background: "var(--surface-2)", color: "var(--accent)",
                          fontSize: ".8rem", fontWeight: 600, cursor: "pointer",
                          textAlign: "center",
                        }}
                      >
                        View all alerts →
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </header>
            <div className="portal-content">{children}</div>
          </main>
        </div>

        {showTweaks ? (
          <div className="tweaks-panel">
            <div className="tweaks-header">
              <div style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
                <span className="tweaks-title">Tweaks</span>
                <span className="tweaks-live">Live</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: ".2rem" }}>
                <button
                  className="tweaks-collapse"
                  type="button"
                  onClick={() => setTweaksCollapsed((current) => !current)}
                  aria-label={tweaksCollapsed ? "Expand tweaks" : "Collapse tweaks"}
                >
                  {tweaksCollapsed ? "v" : "^"}
                </button>
                <button
                  className="tweaks-collapse"
                  type="button"
                  onClick={() => setShowTweaks(false)}
                  aria-label="Hide tweaks"
                >
                  x
                </button>
              </div>
            </div>
            {!tweaksCollapsed ? (
              <div className="tweaks-body">
                <div className="tweaks-row">
                  <div className="tweaks-label">Accent Color</div>
                  <div className="tweaks-swatches">
                    {ACCENT_SWATCHES.map((color) => (
                      <button
                        key={color}
                        type="button"
                        className={`tweaks-swatch${tweaks.accentColor === color ? " is-active" : ""}`}
                        style={{ background: color }}
                        onClick={() => updateTweak("accentColor", color)}
                        aria-label={`Use accent ${color}`}
                      />
                    ))}
                  </div>
                </div>

                <div className="tweaks-toggle-row">
                  <span>Compact Tables</span>
                  <button
                    type="button"
                    className={`tweaks-toggle${tweaks.compactMode ? " is-on" : ""}`}
                    onClick={() => updateTweak("compactMode", !tweaks.compactMode)}
                    aria-pressed={tweaks.compactMode}
                  />
                </div>

                <div className="tweaks-slider-row">
                  <div className="tweaks-slider-label">
                    <span>Sidebar Width</span>
                    <span>{tweaks.sidebarWidth}px</span>
                  </div>
                  <input
                    className="tweaks-slider"
                    type="range"
                    min="190"
                    max="300"
                    value={tweaks.sidebarWidth}
                    onChange={(event) => updateTweak("sidebarWidth", Number(event.target.value))}
                  />
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
    </PortalUiCtx.Provider>
  );
}
