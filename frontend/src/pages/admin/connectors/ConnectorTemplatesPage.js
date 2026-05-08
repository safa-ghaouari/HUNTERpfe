import React, { useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../../components/PortalShell";
import ConnectorTypeBadge from "../../../components/connectors/ConnectorTypeBadge";
import { connectors } from "../../../services/connectorsApi";

export default function ConnectorTemplatesPage() {
  const [templates, setTemplates] = useState([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [search, setSearch]       = useState("");
  const [catFilter, setCatFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("");

  useEffect(() => {
    connectors.listTemplates()
      .then((r) => { setTemplates(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load templates."))
      .finally(() => setLoading(false));
  }, []);

  const cats = [...new Set(templates.map((t) => t.category).filter(Boolean))].sort();
  const catOpts = [
    { value: "",    label: "All categories" },
    ...cats.map((c) => ({ value: c, label: c })),
  ];
  const typeOpts = [
    { value: "",     label: "All types" },
    { value: "pull", label: "Pull connector" },
    { value: "push", label: "Push-based" },
  ];

  const filtered = templates.filter((t) => {
    if (catFilter && t.category !== catFilter) return false;
    if (typeFilter) {
      const PUSH_CATS = ["File Upload", "Webhook", "Syslog"];
      const isPush = PUSH_CATS.includes(t.category) || String(t.description || "").startsWith("PUSH-BASED:");
      if (typeFilter === "push" && !isPush) return false;
      if (typeFilter === "pull" && isPush)  return false;
    }
    if (search) {
      const q = search.toLowerCase();
      return (
        t.name.toLowerCase().includes(q) ||
        (t.category || "").toLowerCase().includes(q) ||
        (t.description || "").toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Connectors"
          title="Connector templates"
          subtitle="Browse available integrations"
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search templates…" />
          <FilterSelect value={catFilter} onChange={setCatFilter} options={catOpts} placeholder="Category" />
          <FilterSelect value={typeFilter} onChange={setTypeFilter} options={typeOpts} placeholder="Type" />
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load templates." detail={error} onRetry={() => window.location.reload()} /> :
         filtered.length === 0 ? (
           <EmptyState label="No templates found." detail="Try clearing your filters." />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "name",        label: "Template" },
                 { key: "category",    label: "Category",    render: (v) => v || "—" },
                 { key: "_type",       label: "Type",        render: (_, row) => <ConnectorTypeBadge template={row} /> },
                 { key: "description", label: "Description", render: (v) => v ? (v.startsWith("PUSH-BASED:") ? v.slice(11) : v) : "—" },
               ]}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
