(function () {
  "use strict";

  const targets = {
    site: ["#live-monitor-site", "Show website"],
    federal: ["#live-monitor-federal", "Show FTC rules"],
    youtube: ["#live-monitor-youtube", "Show YouTube access"],
    policy: ["#policy-review", "Show policy review"],
    drafts: ["#policy-review", "Show drafts"],
    setup: ["#btn-view-onboarding", "Open onboarding"],
    connections: ["#creator-connections", "Show destinations"],
  };

  function showTarget(name) {
    let target = document.querySelector(targets[name][0]);
    if (!target) return;
    if (name === "setup") target.click();
    if (name === "drafts") {
      const draft = target.querySelector(".policy-draft-preview, .policy-draft");
      const details = draft?.closest("details");
      if (details) {
        details.open = true;
        target = details.querySelector("summary");
      }
    }
    if (target.matches("section")) target.tabIndex = -1;
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: "start" });
  }

  function download(manifest, site) {
    const digest = (value) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
    if (!manifest || !site?.template || manifest.site_id !== site.site_id ||
        !/^[0-9a-f]{32}$/.test(manifest.site_id)) throw new Error();
    const expected = site.template;
    if (manifest.version === 2) {
      const entries = Object.entries(manifest.products || {});
      if (Object.keys(manifest).length !== 3 || !entries.length || entries.length > 16 ||
          entries.length !== Object.keys(expected.products || {}).length) throw new Error();
      for (const [id, row] of entries) {
        const saved = expected.products[id];
        if (!digest(id) || !saved || !row || !Object.keys(row).length ||
            Object.keys(row).length !== Object.keys(saved).length ||
            !Object.entries(row).every(([key, value]) =>
              ["privacy_sha256", "terms_sha256"].includes(key) && digest(value) && value === saved[key])) throw new Error();
      }
    } else if (manifest.version !== 1 || Object.keys(manifest).length !== 4 ||
        !["terms_sha256", "privacy_sha256"].every(key =>
          digest(manifest[key]) && manifest[key] === expected[key])) throw new Error();
    const file = new Blob([JSON.stringify(manifest, null, manifest.version === 2 ? 0 : 2) + "\n"],
      { type: "application/json" });
    if (file.size > 4096) throw new Error();
    const link = document.createElement("a");
    link.download = "compliahead.json";
    link.href = URL.createObjectURL(file);
    try {
      document.body.append(link);
      link.click();
    } finally {
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    }
  }

  window.createMonitorReview = function ({ element, button, action }) {
    const review = element("section");
    review.id = "live-monitor-review";
    review.setAttribute("aria-label", "Next steps");

    function renderActions(actions) {
      review.replaceChildren();
      if (!Array.isArray(actions)) return;
      const items = new Map();
      for (const priority of ["review", "info"]) {
        for (const item of actions) {
          if (item?.priority !== priority || !Object.hasOwn(targets, item.target) ||
              items.has(item.target) || typeof item.title !== "string" || !item.title.trim()) continue;
          const [selector, label] = targets[item.target];
          if (!document.querySelector(selector)) continue;
          const row = element("div", "monitor-actions");
          const title = element("span", "", item.title);
          const control = button(label, "review-" + item.target);
          title.id = control.id + "-title";
          control.setAttribute("aria-describedby", title.id);
          control.addEventListener("click", () => showTarget(item.target));
          row.append(title, control);
          items.set(item.target, row);
        }
      }
      const [first, ...rest] = items.values();
      if (!first) return;
      review.append(element("h3", "", "Next step"), first);
      if (rest.length) {
        const more = element("details", "monitor-more");
        more.append(element("summary", "", "More steps (" + rest.length + ")"), ...rest);
        review.append(more);
      }
    }

    function manualSetup(site, downloadButton) {
      const details = element("details", "monitor-manual");
      details.id = "live-monitor-manual";
      const instructions = element("p", "monitor-muted");
      instructions.append("Serve this file as JSON at ", element("code", "", "/.well-known/compliahead.json"),
        ". Use the SHA-256 values of the published documents.");
      details.append(element("summary", "", "Manual setup and file contents"), instructions);
      if (downloadButton) details.append(downloadButton);
      if (site.template) details.append(element("p", "monitor-muted",
        "The values below come from the last local scan. Use them only if the published documents are identical."));
      const manifest = site.template?.products ? {
        version: 2, site_id: site.site_id, products: site.template.products
      } : {
        version: 1,
        site_id: site.site_id,
        terms_sha256: site.template?.terms_sha256 || "<lowercase SHA-256 of terms>",
        privacy_sha256: site.template?.privacy_sha256 || "<lowercase SHA-256 of privacy notice>",
      };
      const example = element("pre", "monitor-example");
      example.append(element("code", "", JSON.stringify(manifest, null, 2)));
      details.append(example);
      return details;
    }

    function setupHint(setup, file) {
      const hint = element("p", "monitor-muted");
      const status = setup?.status;
      if (["ready", "update", "installed"].includes(status)) {
        hint.append(status === "installed" ? "Local file ready" : "Local file only");
        if (setup.path) hint.append(" · ", element("code", "", setup.path));
      } else if (status === "protected") {
        hint.append("Local setup needs write access to ", element("code", "", setup.path || "the website folder"), ".");
        if (file) hint.append(" Download the file for your normal website workflow.");
      } else if (status === "conflict") {
        hint.textContent = "Check the website folder. Studio will leave existing files in place.";
      } else if (status === "review") {
        hint.textContent = "Review the local terms and privacy notice before preparing the file.";
      } else if (file) {
        hint.textContent = "Add the downloaded file to your website’s .well-known folder.";
      } else {
        hint.textContent = "Automatic setup is unavailable. See the manual instructions below.";
      }
      return hint;
    }

    function renderSetup(group, { site, setup }) {
      const setupAction = (label, name) => action(label, name, { setup_revision: setup.revision });
      const undo = setup?.can_undo === true && setupAction("Undo website file", "site_undo");
      const status = setup?.status;
      if (!site) {
        if (status === "protected") group.append(setupHint(setup, false));
        if (undo) {
          const note = element("p", "monitor-muted", "Undo affects only the local file.");
          if (setup.path) note.append(" ", element("code", "", setup.path));
          group.append(note, undo);
        }
        return;
      }

      const prepare = status === "ready" || status === "update";
      const file = setup?.can_download === true && setupAction("Download setup file", "site_download");
      group.append(setupHint(setup, file));
      let primary = status !== "installed" && file;
      if (prepare) {
        primary = setupAction(status === "ready" ? "Prepare website file" : "Update website file", "site_prepare");
      }
      if (primary) {
        primary.className = "btn-primary";
        group.append(primary);
      }
      if ((site.status !== "current" || prepare) && (file || status === "installed")) {
        group.append(element("p", "monitor-muted",
          status === "protected" && file ? "After publishing, check the website to verify its policy metadata." :
            "Publish the file through your usual website workflow. Then check the website to verify its policy metadata."));
      }
      const controls = element("div", "monitor-actions");
      const check = action("Check website now", "site_check");
      if (!primary && site.status !== "current") check.className = "btn-primary";
      controls.append(check);
      if (undo) controls.append(undo);
      group.append(controls);
      if (file || status === "installed") group.append(manualSetup(site, primary !== file && file));
    }

    return { review, renderActions, renderSetup, download };
  };
}());
