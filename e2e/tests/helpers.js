/**
 * Shared helpers and constants for HUNTER E2E tests.
 */

const API_URL = process.env.HUNTER_API_URL || "http://localhost:8000";

const ADMIN = {
  email:    process.env.ADMIN_EMAIL    || "soc.admin@example.local",
  password: process.env.ADMIN_PASSWORD || "n8IRMiN3x4py7LGWW-umkEiM",
};

const CLIENT = {
  email:    process.env.CLIENT_EMAIL    || "client@hunter.local",
  password: process.env.CLIENT_PASSWORD || "clientpass123",
};

/**
 * POST /auth/login and return the access_token.
 * Uses Playwright's APIRequestContext so it works in both API and browser projects.
 */
async function getToken(request, credentials) {
  const resp = await request.post(`${API_URL}/auth/login`, {
    data: { email: credentials.email, password: credentials.password },
  });
  if (!resp.ok()) {
    throw new Error(
      `Login failed for ${credentials.email}: ${resp.status()} ${await resp.text()}`
    );
  }
  const body = await resp.json();
  return body.access_token;
}

/** Return headers with Authorization bearer token. */
function authHeaders(token) {
  return { Authorization: `Bearer ${token}` };
}

module.exports = { API_URL, ADMIN, CLIENT, getToken, authHeaders };
