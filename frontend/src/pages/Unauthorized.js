import React from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../contexts/AuthContext";

export default function Unauthorized() {
  const navigate = useNavigate();
  const { role, logout } = useAuth();

  function goHome() {
    if (role === "admin_soc") return navigate("/admin/dashboard", { replace: true });
    if (role === "client") return navigate("/client/dashboard", { replace: true });
    return navigate("/login", { replace: true });
  }

  return (
    <div className="login-shell" style={{ justifyContent: "center", alignItems: "center" }}>
      <div style={{ textAlign: "center", maxWidth: 400 }}>
        <div style={{ fontSize: "4rem", fontWeight: 700, letterSpacing: "-2px", marginBottom: "0.5rem" }}>
          403
        </div>
        <h1 style={{ fontSize: "1.4rem", marginBottom: "0.5rem" }}>Access Denied</h1>
        <p style={{ marginBottom: "2rem", opacity: 0.7 }}>
          You do not have permission to access this page.
        </p>
        <div style={{ display: "flex", gap: "0.75rem", justifyContent: "center" }}>
          <button className="portal-button portal-button--primary" onClick={goHome}>
            Go to my portal
          </button>
          <button className="portal-button portal-button--secondary" onClick={logout}>
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}
