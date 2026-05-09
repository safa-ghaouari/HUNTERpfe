import React from "react";
import { StatusPill } from "../PortalShell";

export default function ReportVisibilityBadge({ publishedToClient, archived }) {
  if (archived) return <StatusPill tone="neutral">Archived</StatusPill>;
  if (publishedToClient) return <StatusPill tone="success">Published to client</StatusPill>;
  return <StatusPill tone="neutral">Internal only</StatusPill>;
}
