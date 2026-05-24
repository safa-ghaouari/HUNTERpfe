import React, { useCallback, useEffect, useState } from "react";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, StatusPill, useToast,
} from "../../components/PortalShell";
import { notifications } from "../../api/notificationsApi";

function tc(value) {
  return String(value || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function fdt(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

function severityTone(value) {
  return {
    critical: "critical",
    high: "warning",
    medium: "info",
    low: "success",
    info: "neutral",
  }[value] || "neutral";
}

function ClientNotificationsContent() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    setLoading(true);
    notifications.list()
      .then((response) => {
        setData(response.data || []);
        setError("");
      })
      .catch((err) => setError(err.response?.data?.detail || "Failed to load notifications."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleMarkRead = async (id) => {
    try {
      await notifications.markRead(id);
      setData((current) => current.map((item) => (
        item.id === id ? { ...item, is_read: true } : item
      )));
    } catch {
      toast("Failed to mark notification as read", "error");
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await notifications.markAllRead();
      setData((current) => current.map((item) => ({ ...item, is_read: true })));
      toast("All notifications marked as read", "success");
    } catch {
      toast("Failed to mark all as read", "error");
    }
  };

  const unreadCount = data.filter((item) => !item.is_read).length;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader
        eyebrow="Security"
        title="Notifications"
        subtitle="Security alerts and system messages."
      />

      <Panel
        title={`${unreadCount} unread`}
        actions={
          <div className="panel-actions-row">
            {unreadCount > 0 ? (
              <button className="portal-button portal-button--secondary" onClick={handleMarkAllRead}>
                Mark all read
              </button>
            ) : null}
            <button className="portal-button portal-button--secondary" onClick={load}>
              Refresh
            </button>
          </div>
        }
      >
        {loading ? <LoadingState /> :
         error ? <ErrorState label="Could not load notifications." detail={error} onRetry={load} /> :
         data.length === 0 ? <EmptyState label="No notifications yet." /> : (
           <DataTable
             rowKey="id"
             rows={data}
             columns={[
               { key: "is_read", label: "", render: (value) => value ? null : <StatusPill tone="info">New</StatusPill> },
               { key: "title", label: "Title", render: (value) => value || "-" },
               { key: "message", label: "Message", render: (value) => value || "-" },
               { key: "severity", label: "Severity", render: (value) => value ? <StatusPill tone={severityTone(value)}>{tc(value)}</StatusPill> : "-" },
               { key: "created_at", label: "Date", render: fdt },
               {
                 key: "_action",
                 label: "",
                 render: (_, row) => !row.is_read ? (
                   <button
                     className="portal-button portal-button--secondary portal-button--sm"
                     onClick={(event) => {
                       event.stopPropagation();
                       handleMarkRead(row.id);
                     }}
                   >
                     Mark read
                   </button>
                 ) : null,
               },
             ]}
           />
         )}
      </Panel>
    </div>
  );
}

export default function ClientNotificationsPage() {
  return (
    <ClientLayout>
      <ClientNotificationsContent />
    </ClientLayout>
  );
}
