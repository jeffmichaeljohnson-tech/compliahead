(function () {
  "use strict";

  const endpoint = "/api/live-monitor";
  const statuses = {
    off: "Off",
    pending: "Waiting for the first check",
    current: "Current",
    changed: "Changes found",
    active: "Connected",
    unavailable: "Check unavailable",
    expired: "Session expired",
    unconfigured: "Sign-in setup unavailable",
  };

  function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function button(label, id) {
    const node = element("button", "btn-secondary", label);
    node.type = "button";
    node.id = "live-monitor-" + id;
    return node;
  }

  function timeField(label, seconds) {
    const row = element("p", "monitor-muted", label + " ");
    const date = Number.isFinite(seconds) && seconds > 0 ? new Date(seconds * 1000) : null;
    if (date && Number.isFinite(date.getTime())) {
      const time = element("time", "", date.toLocaleString());
      time.dateTime = date.toISOString();
      row.append(time);
    } else {
      row.append("—");
    }
    return row;
  }

  function ruleLink(rule) {
    if (typeof rule.url !== "string") return null;
    try {
      const url = new URL(rule.url);
      if (url.origin !== "https://www.federalregister.gov" ||
          !url.pathname.startsWith("/documents/") || url.username || url.password || url.search || url.hash) {
        return null;
      }
      const link = element("a", "", rule.number);
      link.href = url.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.setAttribute("aria-label", "Federal Register document " + rule.number + " (opens in a new tab)");
      return link;
    } catch {
      return null;
    }
  }

  function isSnapshot(data) {
    return data && (data.revision === null || typeof data.revision === "string") &&
      typeof data.configured === "boolean" && Array.isArray(data.websites) &&
      (data.site === null || typeof data.site?.site_id === "string") &&
      typeof data.federal?.enabled === "boolean" && Array.isArray(data.federal.rules) &&
      Array.isArray(data.federal.new) && typeof data.youtube?.status === "string";
  }

  function init() {
    const panel = document.getElementById("live-monitor");
    if (!panel) return;

    const title = element("h2", "card-title", "Live monitoring");
    const description = element("p", "monitor-muted", "Review status here. Publishing and legal decisions stay with you.");
    const retry = button("Refresh monitoring status", "refresh");
    const message = element("p", "monitor-muted monitor-message");
    message.setAttribute("role", "status");
    const steps = window.createMonitorReview({ element, button, action });
    const content = element("div", "monitor-grid");
    panel.append(title, description, retry, message, steps.review, content);

    const tab = panel.closest(".tab-panel");
    let snapshot;
    let busy = false;
    let wasVisible = false;
    let refreshPending = false;
    let resetYouTubeForm;

    window.addEventListener("pageshow", () => resetYouTubeForm?.());

    function isVisible() {
      return !panel.hidden && !document.hidden && (!tab || (!tab.hidden && tab.classList.contains("active")));
    }

    function action(label, name, extra) {
      const control = button(label, name);
      control.addEventListener("click", () => void refresh(name, extra));
      return control;
    }

    function consent(group, label, name, statement, fields = [], privacy = null) {
      const form = element("form", "monitor-controls");
      const check = element("input");
      check.type = "checkbox";
      check.required = true;
      const authorization = element("label", "monitor-consent");
      authorization.append(check, element("span", "", statement));

      const submit = button(label, name);
      submit.type = "submit";
      submit.disabled = true;
      if (privacy) {
        check.autocomplete = "off";
        form.append(privacy.label);
        resetYouTubeForm = () => {
          privacy.check.checked = false;
          check.checked = false;
          submit.disabled = true;
        };
      }
      form.addEventListener("change", () => {
        submit.disabled = !check.checked || (privacy && !privacy.check.checked) ||
          fields.some((field) => !field.control.value);
      });
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (!check.checked || submit.disabled || busy) return;
        const extra = Object.fromEntries(fields.map(({ name, control }) => [name, control.value]));
        if (privacy) {
          const agreement = privacy.take();
          if (!agreement) return;
          Object.assign(extra, agreement);
          resetYouTubeForm();
        }
        void refresh(name, { authorized: true, ...extra });
      });
      form.append(...fields.map(({ label }) => label), authorization, submit);
      group.append(form);
    }

    function section(name, title, data) {
      const group = element("section", "monitor-source");
      const heading = element("h3", "", title);
      heading.id = "live-monitor-" + name;
      heading.tabIndex = -1;
      group.setAttribute("aria-labelledby", heading.id);
      const status = data.status === "expired" && name !== "youtube" ? "Check overdue" :
        Object.hasOwn(statuses, data.status) ? statuses[data.status] : "Status unavailable";
      group.append(heading, element("p", "monitor-state", status), timeField("Last check", data.checked_at));
      content.append(group);
      return group;
    }

    function productNotices(group, products) {
      if (!products?.length) return;
      const state = {current: "matches", changed: "differs", local: "local copy",
        missing: "no local document", ambiguous: "conflicting copies"};
      const list = element("div", "monitor-products");
      list.append(element("h4", "", "Policy files by product"));
      for (const product of products) {
        const details = element("details", "monitor-product");
        const summary = element("summary");
        summary.append(element("strong", "", product.route ? "/" + product.route : "Main site"),
          element("span", "", "Terms · " + state[product.terms.status] +
            " / Privacy · " + state[product.privacy.status]));
        details.append(summary);
        for (const notice of [product.terms, product.privacy]) {
          for (const path of notice.paths) details.append(element("code", "", path));
        }
        list.append(details);
      }
      if (products.length > 16) {
        list.append(element("p", "", "This file supports up to 16 products. Review the website scope."));
      } else if (products.some(row => [row.terms, row.privacy].some(item => item.status === "ambiguous"))) {
        list.append(element("p", "", "Resolve conflicting copies within the same product before preparing a file."));
      } else if (products.some(row => [row.terms, row.privacy].some(item => item.status === "missing"))) {
        list.append(element("p", "", "Each product uses its own notices. Missing documents keep the whole-site release check on hold."));
      }
      group.append(list);
    }

    function render(data) {
      content.replaceChildren();

      const site = section("site", "Website policy versions", data.site || { status: "off" });
      if (data.site?.status === "changed" && data.site.template?.products) {
        const incomplete = data.products?.some(row => [row.terms, row.privacy].some(n => n.status === "missing"));
        site.querySelector(".monitor-state").textContent = incomplete
          ? "Incomplete product coverage" : "Product versions differ";
      }
      if (data.paused) site.append(element("p", "", "Releases remain on hold for " + data.paused +
        ". Reconnect or remove this destination in Studio."));
      if (data.site) {
        site.append(element("p", "", data.site.origin));
        if (data.site.status === "changed" && !data.site.template?.products) {
          site.append(element("p", "", "The published metadata differs from the local policy copies. Review both versions before updating."));
        }
      }
      productNotices(site, data.products);
      steps.renderSetup(site, data);
      if (data.site) {
        site.append(action("Stop website monitoring", "site_stop"), element("p", "monitor-muted",
          "Stopping ends requests and holds releases until you reconnect or remove this destination."));
      } else if (data.configured && data.websites.length) {
        site.append(element("p", "monitor-muted",
          "Compare your website’s policy metadata with local terms and privacy copies. The first successful check starts daily checks."));
        const select = element("select");
        select.required = true;
        const label = element("label", "monitor-controls", "Saved website");
        const placeholder = element("option", "", "Choose a website");
        placeholder.value = "";
        select.append(placeholder);
        for (const origin of data.websites) {
          const option = element("option", "", origin);
          option.value = origin;
          select.append(option);
        }
        label.append(select);
        consent(site, "Enable website monitoring", "site_enable",
          "I have the website owner's authorization to monitor this endpoint.",
          [{ name: "origin", control: select, label }]);
      } else {
        site.append(element("p", "monitor-muted", data.configured ? "Save a website selection in Studio to enable monitoring." :
          "Website comparison needs a complete policy scan with All files selected in Setup."));
      }

      const federal = section("federal", "FTC final rules", data.federal);
      federal.append(element("p", "monitor-muted",
        "Checks the latest 20 FTC final rules daily while Studio or Autopilot runs. The first check sets a baseline. No project data is sent."));
      if (data.federal.enabled) {
        if (data.federal.gap) federal.append(element("p", "", "Some entries may have left the latest 20. Review earlier dates in the Federal Register."));
        if (data.federal.new.length) {
          const list = element("ul", "monitor-rules");
          for (const number of data.federal.new) {
            const rule = data.federal.rules.find((entry) => entry.number === number);
            const row = element("li");
            row.append((rule && ruleLink(rule)) || document.createTextNode(number));
            if (rule?.date) row.append(" · " + rule.date);
            list.append(row);
          }
          federal.append(element("h4", "", "New entries"), list);
        }
        const controls = element("div", "monitor-actions");
        controls.append(action("Check FTC rules now", "federal_check"));
        if (data.federal.new.length || data.federal.gap) controls.append(action("Mark entries seen", "federal_seen"));
        controls.append(action("Stop FTC monitoring", "federal_stop"));
        federal.append(controls);
      } else {
        consent(federal, "Enable FTC monitoring", "federal_enable",
          "I authorize checks of the official public FTC final rule index.");
      }

      const youtube = section("youtube", "YouTube channel access", data.youtube);
      resetYouTubeForm = null;
      const privacy = window.createYouTubeNotice();
      youtube.append(element("p", "monitor-muted",
        "Studio uses YouTube API Services to check channel IDs about every 15 minutes for up to one hour. " +
        "Closing the window can leave monitoring active. Use Stop YouTube monitoring to end the session."),
        privacy.links);
      if (data.youtube.expires) youtube.append(timeField("Access expires", data.youtube.expires));
      if (Number.isInteger(data.youtube.count) && data.youtube.status === "active") {
        youtube.append(element("p", "", data.youtube.count + (data.youtube.count === 1 ? " channel" : " channels")));
      }
      const controls = element("div", "monitor-actions");
      if (["active", "pending", "unavailable"].includes(data.youtube.status)) {
        if (data.youtube.status !== "pending") controls.append(action("Check YouTube access now", "youtube_check"));
        controls.append(action("Stop YouTube monitoring", "youtube_stop"));
        youtube.append(controls);
      }
      if (["off", "expired"].includes(data.youtube.status)) {
        consent(youtube, "Continue to Google", "youtube_start",
          "I authorize read-only checks of my YouTube channel IDs for this Studio session.", [], privacy);
      }
      steps.renderActions(data.actions);
    }

    async function request(options) {
      const response = await fetch(endpoint, { cache: "no-store", ...options });
      const data = await response.json().catch(() => null);
      return { response, data };
    }

    async function refresh(name, extra) {
      if (busy || !isVisible()) return;
      const previousFocus = document.activeElement;
      busy = true;
      panel.setAttribute("aria-busy", "true");
      refreshPending = false;
      message.textContent = "Updating monitoring status…";
      let nextFocus;
      try {
        let options;
        if (name) {
          if (!snapshot) throw new Error();
          const meta = await fetch("/api/bootstrap-meta", { cache: "no-store" });
          if (!meta.ok) throw new Error();
          const { csrf_token: token } = await meta.json();
          if (typeof token !== "string" || !token) throw new Error();
          options = {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token },
            body: JSON.stringify({ action: name, revision: snapshot.revision, ...extra }),
          };
        }
        let { response, data } = await request(options);
        const conflict = Boolean(name && response.status === 409);
        if (response.ok && name === "site_download") {
          steps.download(data.manifest, snapshot.site);
          message.textContent = "Download requested for compliahead.json.";
          return;
        }
        if (response.ok && name === "youtube_start") {
          const target = new URL(data.url);
          if (target.origin !== "https://accounts.google.com" || target.pathname !== "/o/oauth2/v2/auth" ||
              target.username || target.password) throw new Error();
          window.location.assign(target.href);
          return;
        }
        const missingStatus = name && response.ok && !isSnapshot(data);
        if (conflict || missingStatus) {
          ({ response, data } = await request());
        }
        if (response.status === 400 && name?.endsWith("_check")) {
          message.textContent = "Allow 30 seconds between checks and refresh the monitoring status.";
          return;
        }
        if (!response.ok || !isSnapshot(data)) throw new Error();
        snapshot = data;
        render(data);
        if (name && panel.contains(previousFocus) && !previousFocus.isConnected) {
          const replacement = document.getElementById(previousFocus.id);
          nextFocus = replacement && !replacement.disabled ? replacement :
            document.getElementById("live-monitor-" + name.split("_")[0]);
        }
        if (conflict) message.textContent = "Settings or files changed. Review the latest status and retry.";
        else if (missingStatus) message.textContent = "Result unavailable. Review the refreshed status.";
        else if (name === "site_prepare") message.textContent = "Website file prepared locally. Publishing is a separate step.";
        else if (name === "site_undo") message.textContent = "Local website file change undone.";
        else message.textContent = name ? "Monitoring status updated." : "";
      } catch {
        message.textContent = name
          ? "Studio could not update monitoring. Refresh the status and try again."
          : "Studio could not load monitoring status. Refresh to try again.";
      } finally {
        busy = false;
        panel.removeAttribute("aria-busy");
        if (name) window.CompliAheadOverview?.refresh();
        if (refreshPending && isVisible()) void refresh();
        else if (nextFocus && isVisible() && document.activeElement === document.body) nextFocus.focus();
      }
    }

    function followTab() {
      const visible = isVisible();
      if (visible && !wasVisible) {
        if (busy) refreshPending = true;
        else void refresh();
      }
      wasVisible = visible;
    }

    retry.addEventListener("click", () => void refresh());
    document.addEventListener("compliahead-review-changed", () => {
      if (busy) refreshPending = true;
      else void refresh();
    });
    const observer = new MutationObserver(followTab);
    if (tab) observer.observe(tab, { attributes: true, attributeFilter: ["class", "hidden"] });
    observer.observe(panel, { attributes: true, attributeFilter: ["hidden"] });
    document.addEventListener("visibilitychange", followTab);
    followTab();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
}());
