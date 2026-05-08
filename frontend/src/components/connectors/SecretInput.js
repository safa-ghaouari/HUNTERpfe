import React, { useState } from "react";
import { StatusPill } from "../PortalShell";

/**
 * Password input that transitions to a "Stored securely" indicator
 * once the secret has been submitted to the backend.
 * isSaved=true means the backend already holds the secret.
 * onClear resets to input mode so the user can replace the secret.
 */
export default function SecretInput({
  value,
  onChange,
  placeholder = "Enter secret…",
  isSaved = false,
  onClear,
  disabled = false,
}) {
  const [show, setShow] = useState(false);

  if (isSaved) {
    return (
      <div style={{ display: "flex", alignItems: "center", gap: ".6rem" }}>
        <StatusPill tone="success">Stored securely in Vault</StatusPill>
        {onClear && (
          <button
            type="button"
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={onClear}
          >
            Replace
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="login-input-row">
      <input
        className="form-input"
        type={show ? "text" : "password"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        disabled={disabled}
        autoComplete="new-password"
      />
      <button
        type="button"
        className="login-show-btn"
        onClick={() => setShow((s) => !s)}
        tabIndex={-1}
      >
        {show ? "HIDE" : "SHOW"}
      </button>
    </div>
  );
}
