"use strict";

/**
 * Nomos-42 Partner OEM Chameleon Embed Widget (`chameleon_embed.js`)
 * - Renders inside an isolated closed ShadowRoot while inheriting host typography and theme tokens.
 * - Uses strict DOM `createElement` + `textContent` construction to prevent markup-injection vectors.
 */

function mountNomosChameleonBadge(hostElement, options) {
  if (!hostElement || typeof hostElement.attachShadow !== "function") {
    throw new Error("Valid host DOM element with Shadow DOM support required");
  }
  const opts = options || {};
  const shadow = hostElement.attachShadow({ mode: "closed" });

  const style = hostElement.ownerDocument.createElement("style");
  style.textContent = [
    ":host { font-family: inherit; color: inherit; display: inline-block; }",
    ".pill { display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 999px;",
    "  border: 1px solid currentColor; font-size: 12px; font-weight: 600; cursor: pointer; }",
    ".dot { width: 8px; height: 8px; border-radius: 50%; background: #1D5CFF; display: inline-block; }"
  ].join("\n");

  const pill = hostElement.ownerDocument.createElement("button");
  pill.type = "button";
  pill.className = "pill";

  const dot = hostElement.ownerDocument.createElement("span");
  dot.className = "dot";

  const label = hostElement.ownerDocument.createElement("span");
  const profile = String(opts.profile || "SHIELD").toUpperCase();
  const partner = String(opts.partnerName || "OEM").trim();
  label.textContent = "Nomos-42 " + partner + " [" + profile + "]";

  pill.appendChild(dot);
  pill.appendChild(label);
  if (typeof opts.onInspect === "function") {
    pill.addEventListener("click", () => opts.onInspect({ profile, partner }));
  }

  shadow.appendChild(style);
  shadow.appendChild(pill);
  return { profile, partner, mounted: true };
}

if (typeof module !== "undefined") {
  module.exports = { mountNomosChameleonBadge };
}
