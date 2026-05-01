"""GraphQL query templates for Secureworks Taegis XDR API."""

TEST_CONNECTION_QUERY = """
query TestConnection {
  currentUser {
    id
    email
  }
}
"""

ALERTS_QUERY = """
query GetAlerts($rn: String, $status: [AlertStatus!], $fromDate: String, $toDate: String, $limit: Int, $offset: Int) {
  alertsServiceSearch(
    in: {
      rn: $rn
      filterBy: {
        statuses: $status
        fromDate: $fromDate
        toDate: $toDate
      }
      limit: $limit
      offset: $offset
    }
  ) {
    alerts {
      id
      headline
      description
      severity {
        value
      }
      status {
        value
      }
      confidence {
        value
      }
      createdAt
      updatedAt
      events {
        sensortype
        entities {
          ... on AlertEntityEndpoint {
            __typename
            hostname
            ipAddresses
            username
          }
          ... on AlertEntityUser {
            __typename
            username
            emailAddress
          }
          ... on AlertEntityDomain {
            __typename
            name
          }
          ... on AlertEntityProcess {
            __typename
            name
            commandLine
          }
          ... on AlertEntityFile {
            __typename
            sha256
            md5
            sha1
            name
          }
          ... on AlertEntityUrl {
            __typename
            url
          }
          ... on AlertEntityNetworkTraffic {
            __typename
            sourceIp
            destinationIp
            sourcePort
            destinationPort
          }
        }
      }
    }
    totalCount
  }
}
"""

INVESTIGATIONS_QUERY = """
query GetInvestigations($fromDate: String, $toDate: String, $limit: Int, $offset: Int) {
  investigationsSearch(
    in: {
      filterBy: {
        fromDate: $fromDate
        toDate: $toDate
      }
      limit: $limit
      offset: $offset
    }
  ) {
    investigations {
      id
      shortId
      title
      description
      keyFindings
      status
      severity
      createdAt
      updatedAt
    }
    totalCount
  }
}
"""

INVESTIGATION_DETAILS_QUERY = """
query GetInvestigationDetails($id: ID!) {
  investigationById(id: $id) {
    id
    shortId
    title
    description
    keyFindings
    status
    severity
    createdAt
    updatedAt
    alerts {
      id
      headline
    }
  }
}
"""

ENTITIES_QUERY = """
query GetEntities($fromDate: String, $toDate: String, $limit: Int, $offset: Int) {
  entitiesSearch(
    in: {
      filterBy: {
        fromDate: $fromDate
        toDate: $toDate
      }
      limit: $limit
      offset: $offset
    }
  ) {
    entities {
      id
      type
      value
      ... on EndpointEntity {
        hostname
        ipAddresses
        username
        macAddress
      }
      ... on UserEntity {
        username
        emailAddress
      }
      ... on DomainEntity {
        name
      }
    }
    totalCount
  }
}
"""

OBSERVABLE_SEARCH_QUERY = """
query SearchObservable($value: String!) {
  observableSearch(value: $value) {
    id
    type
    value
    malicious
    confidence
    relatedAlerts {
      id
      headline
    }
  }
}
"""
