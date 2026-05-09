import React, { useState } from "react";
import { useToast } from "../PortalShell";
import { reports } from "../../services/reportsApi";

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export default function ReportDownloadButton({ reportId, filename, clientMode = false, disabled = false, label }) {
  const toast = useToast();
  const [loading, setLoading] = useState(false);

  async function handleDownload() {
    setLoading(true);
    try {
      const r = clientMode
        ? await reports.clientDownload(reportId)
        : await reports.download(reportId);

      const name = filename || `report-${reportId}.pdf`;
      triggerBlobDownload(r.data, name);
    } catch (err) {
      const status = err.response?.status;
      if (status === 404) toast("Report PDF not ready yet.", "error");
      else if (status === 403) toast("Not authorised to download this report.", "error");
      else toast(err.response?.data?.detail || "Download failed.", "error");
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      className="portal-button portal-button--secondary portal-button--sm"
      onClick={handleDownload}
      disabled={disabled || loading}
    >
      {loading ? "Downloading…" : (label || "Download PDF")}
    </button>
  );
}
