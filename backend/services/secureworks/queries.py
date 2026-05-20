"""GraphQL query templates for Secureworks Taegis XDR API."""

TEST_CONNECTION_QUERY = """
query TestConnection {
  currentSubject {
    id
  }
}
"""

# alertsServiceSearch uses CQL via `cql_query`. Time filters live in the CQL
# itself (e.g. "FROM alert EARLIEST=-7d LATEST=now").
ALERTS_QUERY = """
query GetAlerts($in: SearchRequestInput!) {
  alertsServiceSearch(in: $in) {
    alerts {
      list {
        id
        status
        threat_score
        tags
        attack_technique_ids
        metadata {
          title
          description
          severity
          confidence
          created_at  { seconds nanos }
          began_at    { seconds nanos }
          ended_at    { seconds nanos }
          updated_at  { seconds nanos }
        }
        priority { value }
        sensor_types
      }
      total_results
      next_offset
    }
  }
}
"""

INVESTIGATIONS_QUERY = """
query GetInvestigations($arguments: InvestigationsV2Arguments!) {
  investigationsV2(arguments: $arguments) {
    totalCount
    investigations {
      id
      shortId
      title
      status
      type
      priority
      keyFindings
      tags
      createdAt
      updatedAt
      archivedAt
      closeReason
      alertsEvidenceCount
      eventsEvidenceCount
      assetsEvidenceCount
    }
  }
}
"""

INVESTIGATION_DETAILS_QUERY = """
query GetInvestigationDetails($arguments: InvestigationV2Arguments!) {
  investigationV2(arguments: $arguments) {
    id
    shortId
    title
    status
    type
    priority
    keyFindings
    tags
    createdAt
    updatedAt
    archivedAt
    closeReason
    alertsEvidence {
      id
      alertId
      isGenesis
    }
    alertsEvidenceCount
    eventsEvidenceCount
    assetsEvidenceCount
  }
}
"""
