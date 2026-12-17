"use strict";

const STUDIO_DEFAULT_PORT = "8432";
const STUDIO_DEFAULT_HOST = "localhost";
const STUDIO_DEFAULT_URL = "http://localhost:8432/";
// The scheme and host come only from this table, so a preference can never point the Studio at a remote origin.
const STUDIO_LOOPBACK_PREFIXES = Object.freeze({ "127.0.0.1": "http://127.0.0.1:", localhost: "http://localhost:" });
const ALLOWED_STUDIO_TABS = new Set(["covenant", "readiness", "shields", "quorum", "inchat"]);

// Integer 1..65535 written in plain decimal digits (surrounding spaces ignored); empty or absent means the default port.
function parseStudioPort(value) {
  const text = typeof value === "number" ? String(value) : typeof value === "string" ? value.trim() : value;
  if (text === undefined || text === null || text === "") {
    return Number(STUDIO_DEFAULT_PORT);
  }
  if (typeof text !== "string" || !/^[0-9]{1,5}$/.test(text)) {
    return null;
  }
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : null;
}

// Only `127.0.0.1` or `localhost`; any other host is refused, never rewritten.
function buildStudioOrigin(host, port) {
  const h = host === undefined || host === null || host === "" ? STUDIO_DEFAULT_HOST : host;
  if (typeof h !== "string" || !Object.prototype.hasOwnProperty.call(STUDIO_LOOPBACK_PREFIXES, h)) {
    return { ok: false, error: "STUDIO_HOST_NOT_LOOPBACK" };
  }
  const p = parseStudioPort(port);
  if (p === null) {
    return { ok: false, error: "INVALID_STUDIO_PORT" };
  }
  return { ok: true, origin: `${STUDIO_LOOPBACK_PREFIXES[h]}${p}/` };
}

function loadRaycastApi() {
  try {
    // eslint-disable-next-line global-require
    return require("@raycast/api");
  } catch (_) {
    return null;
  }
}

function readPreferences(raycastApi) {
  try {
    if (raycastApi && typeof raycastApi.getPreferenceValues === "function") {
      const prefs = raycastApi.getPreferenceValues();
      return prefs && typeof prefs === "object" ? prefs : {};
    }
  } catch (_) {
    // Executed outside the Raycast host environment
  }
  return {};
}

async function openComplianceStudio(options) {
  const opts = options && typeof options === "object" ? options : {};
  const tab = ALLOWED_STUDIO_TABS.has(String(opts.tab || "")) ? String(opts.tab) : "readiness";
  const deepLink = `compliahead://studio?tab=${encodeURIComponent(tab)}`;
  const raycastApi = opts.raycastApi === undefined ? loadRaycastApi() : opts.raycastApi;
  const prefs = readPreferences(raycastApi);
  const origin = buildStudioOrigin(opts.host, opts.port !== undefined ? opts.port : prefs.studioPort);
  if (!origin.ok) {
    return { ok: false, opened_external: false, error: origin.error, deep_link: deepLink, tab };
  }
  const targetUrl = `${origin.origin}?tab=${encodeURIComponent(tab)}`;

  let openedExternal = false;
  try {
    if (raycastApi && typeof raycastApi.open === "function") {
      await raycastApi.open(targetUrl);
      openedExternal = true;
    }
  } catch (_) {
    openedExternal = false;
  }

  return {
    ok: true,
    opened_external: openedExternal,
    studio_url: targetUrl,
    deep_link: deepLink,
    tab,
  };
}

module.exports = {
  openComplianceStudio,
  buildStudioOrigin,
  parseStudioPort,
  STUDIO_DEFAULT_URL,
  STUDIO_DEFAULT_PORT,
  STUDIO_LOOPBACK_PREFIXES,
  ALLOWED_STUDIO_TABS,
  default: openComplianceStudio,
};
