/** Surfaces page controller (`surfaces.js`). Rows are built with textContent only. */
(function () {
  "use strict";

  function addRow(tbody, cells) {
    if (!tbody) {
      return;
    }
    const row = document.createElement("tr");
    cells.forEach(function (text) {
      const cell = document.createElement("td");
      cell.textContent = String(text);
      row.appendChild(cell);
    });
    tbody.appendChild(row);
  }

  async function load() {
    const httpBody = document.getElementById("surfaces-http-body");
    const fileBody = document.getElementById("surfaces-file-body");
    try {
      const res = await fetch("/api/surfaces");
      if (!res.ok) {
        addRow(httpBody, ["Surfaces API", "/api/surfaces", "HTTP " + res.status]);
        return;
      }
      const data = await res.json();
      const httpSurfaces = Array.isArray(data && data.http_surfaces) ? data.http_surfaces : [];
      const fileSurfaces = Array.isArray(data && data.file_surfaces) ? data.file_surfaces : [];
      httpSurfaces.forEach(function (s) { addRow(httpBody, [s.label, s.path, "HTTP " + s.status_code]); });
      fileSurfaces.forEach(function (s) { addRow(fileBody, [s.label, s.path, s.file_present ? "Yes" : "No", s.note]); });
    } catch (err) {
      addRow(httpBody, ["Surfaces API", "/api/surfaces", "Offline: " + String(err && err.message ? err.message : err)]);
    }
  }
  load();
})();
