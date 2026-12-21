(function () {
  "use strict";

  const statuses = {
    NOT_CONFIGURED: "Set up local policy review",
    DISABLED: "Local monitoring is off",
    NOT_CHECKED: "Waiting for the first check",
    REVIEW: "Local document changes ready for review",
    OBSERVED: "Local documents checked",
    INCOMPLETE: "Local check incomplete",
    SOURCE_UNAVAILABLE: "One or more linked sources need attention",
    NO_FOLDERS: "Choose project folders in Setup to start",
  };
  const events = { new: "New", changed: "Changed", removed: "Removed", unchanged: "Unchanged" };
  const regions = { california_notice: "CA", colorado_opt_out: "CO", texas_notice: "TX", virginia_notice: "VA",
    delaware_contact: "DE", iowa_appeal: "IA", minnesota_update: "MN", utah_purposes: "UT",
    kentucky_appeal: "KY", maryland_consent: "MD", nebraska_categories: "NE", tennessee_rights: "TN",
    montana_languages: "MT", new_hampshire_requests: "NH", rhode_island_disclosure: "RI", washington_health_link: "WA",
    connecticut_opt_out_link: "CT", florida_annual_notice: "FL", indiana_sharing: "IN", new_jersey_changes: "NJ",
    illinois_biometrics: "IL", north_carolina_renewal: "NC", new_york_withdrawal: "NY", vermont_cancellation: "VT",
    hawaii_trial: "HI", massachusetts_renewal: "MA", maine_enrollment: "ME",
    georgia_cancellation: "GA", idaho_reminder: "ID", michigan_free_offer: "MI", north_dakota_change: "ND",
    ohio_offer_terms: "OH", pennsylvania_sponsorship: "PA", wisconsin_future_price: "WI", west_virginia_quantity: "WV",
    arizona_distribution: "AZ", kansas_proof: "KS", louisiana_renewal: "LA", missouri_material_terms: "MO",
    south_carolina_selection: "SC", wyoming_warranty: "WY",
    alaska_emblem: "AK", alabama_remote_sales: "AL", arkansas_cancellation: "AR",
    mississippi_remote_sales: "MS", new_mexico_receipts: "NM", nevada_tracking: "NV",
    oklahoma_origin: "OK", oregon_acknowledgment: "OR", south_dakota_savings: "SD",
    california_digital_license: "CA",
    california_reminder: "CA",
    california_likeness: "CA",
    dc_trial: "DC",
    dc_pricing: "DC",
    florida_likeness: "FL",
    illinois_identity: "IL",
    illinois_cancellation: "IL",
    new_york_synthetic: "NY",
    new_york_likeness: "NY",
    new_york_renewal: "NY",
    utah_ai_chat: "UT",
    washington_identity: "WA" };
  const factLabels = {
    endorsement: "I endorse brands with a material connection",
    youtube_paid_promotion: "Require a paid promotion check for every YouTube video in this project",
    california_notice: "My commercial site collects personal information from California consumers",
    colorado_opt_out: "I am subject to Colorado opt-out signal requirements",
    texas_notice: "Texas Data Privacy and Security Act notice provisions apply to my site",
    virginia_notice: "Virginia Consumer Data Protection Act notice provisions apply to my site",
    delaware_contact: "Delaware privacy notice provisions apply to my site",
    iowa_appeal: "Iowa privacy notice provisions apply to my site",
    minnesota_update: "Minnesota privacy notice provisions apply to my site",
    utah_purposes: "Utah privacy notice provisions apply to my site",
    kentucky_appeal: "Kentucky privacy notice provisions apply to my site",
    maryland_consent: "Maryland privacy notice provisions apply to my site",
    nebraska_categories: "Nebraska privacy notice provisions apply to my site",
    tennessee_rights: "Tennessee privacy notice provisions apply to my site",
    montana_languages: "Montana privacy notice language provisions apply to my site",
    new_hampshire_requests: "New Hampshire consumer request provisions apply to my site",
    rhode_island_disclosure: "Rhode Island sale or targeted advertising disclosures apply to my site",
    washington_health_link: "Washington consumer health data privacy policy provisions apply to my site",
    connecticut_opt_out_link: "Connecticut website opt-out link provisions apply to my site",
    florida_annual_notice: "Florida’s annual privacy notice update provision applies to my site",
    indiana_sharing: "Indiana privacy notice provisions apply to my site",
    new_jersey_changes: "New Jersey privacy notice provisions apply to my site",
    illinois_biometrics: "Illinois biometric retention policy provisions apply to my site",
    north_carolina_renewal: "North Carolina automatic renewal disclosures apply to my site's offer",
    new_york_withdrawal: "New York Child Data Protection Act consent withdrawal provisions apply to my site",
    vermont_cancellation: "Vermont online cancellation provisions apply to my site's automatically renewing contract",
    hawaii_trial: "Hawaii free trial acknowledgment provisions apply to my subscription",
    massachusetts_renewal: "Massachusetts recurring charge disclosures apply to my checkout",
    maine_enrollment: "Maine automatic subscription renewal consent provisions apply to my signup",
    georgia_cancellation: "Georgia online cancellation provisions apply to my subscription",
    idaho_reminder: "Idaho extended renewal reminders apply to my online subscription renewing for at least 12 months",
    michigan_free_offer: "Michigan free-offer disclosures apply to my promotion",
    north_dakota_change: "North Dakota notice provisions apply to a material change in my automatically renewing agreement",
    ohio_offer_terms: "Ohio’s digital offer disclosures apply to my website promotion",
    pennsylvania_sponsorship: "Pennsylvania’s sponsorship provisions apply to my product or service page",
    wisconsin_future_price: "Wisconsin’s price comparison rules apply to my comparison with a future price",
    west_virginia_quantity: "West Virginia’s quantity disclosures apply to my offer with planned supply below expected demand",
    arizona_distribution: "Arizona’s advertising provisions apply to my sales or delivery claims",
    kansas_proof: "Kansas substantiation provisions apply to my claim that a product benefit is proven",
    louisiana_renewal: "Louisiana’s renewal disclosures apply to my automatically renewing consumer contract",
    missouri_material_terms: "Missouri’s material fact provisions apply to my merchandise offer in or from Missouri",
    south_carolina_selection: "South Carolina’s special selection provisions apply to my offer telling visitors they were chosen",
    wyoming_warranty: "Wyoming’s warranty representation provisions apply to my consumer offer",
    alaska_emblem: "My site uses the Made In Alaska program logo",
    alabama_remote_sales: "Alabama’s remote seller registration guidance applies to my direct retail sales",
    arkansas_cancellation: "Arkansas’s online cancellation provisions apply to my online subscription offer",
    mississippi_remote_sales: "Mississippi’s guidance for out-of-state sellers applies to my website sales",
    new_mexico_receipts: "New Mexico’s gross receipts guidance for sellers without physical presence applies to my business",
    nevada_tracking: "Nevada’s privacy notice provisions for website operators apply to my site",
    oklahoma_origin: "Oklahoma’s geographic origin provisions apply to my product listing",
    oregon_acknowledgment: "Oregon’s acknowledgment provisions apply to my automatic renewal or continuous service offer",
    south_dakota_savings: "South Dakota’s recordkeeping provisions apply to my advertised savings claim",
    california_digital_license: "California digital goods license disclosures apply to my purchase page",
    california_reminder: "California’s annual subscription reminder applies to this plan",
    california_likeness: "California’s consent provisions apply to a person’s voice or likeness in my website ad",
    dc_trial: "DC trial pricing disclosures apply to my automatic renewal offer",
    dc_pricing: "DC price comparison provisions apply to my advertised discount",
    florida_likeness: "Florida’s commercial likeness provisions apply to my promotion",
    illinois_identity: "Illinois commercial identity provisions apply to my use of a living person’s identity",
    illinois_cancellation: "Illinois cancellation notice provisions apply to my online subscription",
    new_york_synthetic: "New York’s synthetic performer disclosure applies to my website advertisement",
    new_york_likeness: "New York’s written consent provisions apply to a living person featured in my ad",
    new_york_renewal: "New York’s renewal term disclosures apply to my checkout",
    utah_ai_chat: "Utah’s AI disclosure provisions apply to my customer chat",
    washington_identity: "Washington’s identity provisions apply to my ad or fundraiser",
  };
  const sourceHosts = new Set(["www.ftc.gov", "leginfo.legislature.ca.gov", "coag.gov",
    "www.texasattorneygeneral.gov", "law.lis.virginia.gov", "delcode.delaware.gov",
    "www.legis.iowa.gov", "www.revisor.mn.gov", "le.utah.gov", "apps.legislature.ky.gov",
    "mgaleg.maryland.gov", "www.nebraskalegislature.gov", "www.tn.gov",
    "archive.legmt.gov", "gc.nh.gov", "webserver.rilegislature.gov", "app.leg.wa.gov",
    "portal.ct.gov", "www.flsenate.gov", "www.in.gov", "pub.njleg.state.nj.us",
    "www.ilga.gov", "www.ncleg.gov", "www.nysenate.gov", "legislature.vermont.gov",
    "data.capitol.hawaii.gov", "www.mass.gov", "legislature.maine.gov", "support.google.com",
    "consumer.georgia.gov", "legislature.idaho.gov", "legislature.mi.gov", "ndlegis.gov",
    "codes.ohio.gov", "www.legis.state.pa.us", "datcp.wi.gov", "code.wvlegislature.gov",
    "www.azleg.gov", "www.kslegislature.gov", "www.legis.la.gov", "revisor.mo.gov", "www.scstatehouse.gov", "wyoleg.gov",
    "www.commerce.alaska.gov", "www.revenue.alabama.gov", "arkleg.state.ar.us", "www.dor.ms.gov",
    "www.tax.newmexico.gov", "www.leg.state.nv.us", "oklegislature.gov", "www.oregonlegislature.gov", "sdlegislature.gov",
    "oag.ca.gov", "code.dccouncil.gov", "legislation.nysenate.gov"]);

  function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function button(label, primary = false) {
    const node = element("button", primary ? "btn-primary" : "btn-secondary", label);
    node.type = "button";
    return node;
  }

  function sourceLink(item) {
    if (typeof item.source_url !== "string") return null;
    try {
      const url = new URL(item.source_url);
      if (url.protocol !== "https:" || !sourceHosts.has(url.hostname) || url.port || url.username || url.password) {
        return null;
      }
      const link = element("a", "", item.source_label || url.hostname);
      link.href = url.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.setAttribute("aria-label", link.textContent + " (opens in a new tab)");
      return link;
    } catch {
      return null;
    }
  }

  async function requestSnapshot(options) {
    const response = await fetch("/api/policy-review", { cache: "no-store", ...options });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(typeof data?.error === "string" ? data.error : "Studio could not load policy review.");
    }
    if (!data || !Object.hasOwn(statuses, data.status) || typeof data.configured !== "boolean" ||
        typeof data.enabled !== "boolean" || !data.state_names || !data.facts ||
        !Array.isArray(data.states) || !Array.isArray(data.unsupported) ||
        !Array.isArray(data.documents) || !Array.isArray(data.guidance)) {
      throw new Error("Studio received an incomplete policy review response.");
    }
    return data;
  }

  function init() {
    const panel = document.getElementById("policy-review");
    if (!panel) return;

    const tab = panel.closest(".tab-panel");
    let snapshot;
    let busy = false;
    let dirty = false;
    let loadFailed = false;
    let wasVisible = false;
    let refreshPending = false;

    const title = element("h2", "card-title", "Policy review");
    const intro = element("p", "policy-hint", "Check local terms and privacy notices, with U.S. guidance for selected activities. Changes on external sites require updated copies.");
    const status = element("p", "policy-state");
    status.setAttribute("role", "status");
    const checked = element("p", "policy-hint");
    const scope = element("p", "policy-hint");
    const notice = element("p", "policy-notice");
    notice.setAttribute("role", "status");

    const config = element("details", "policy-config");
    const configTitle = element("summary", "", "Configure policy review");
    const form = element("form", "policy-group");
    const statesField = element("fieldset", "policy-group");
    statesField.append(element("legend", "", "U.S. states and District of Columbia"));
    statesField.setAttribute("aria-describedby", "policy-coverage");
    const coverage = element("p", "policy-hint", "Choose where your project operates. We cover selected topics in all 50 states and the District of Columbia. Each question is independent.");
    coverage.id = "policy-coverage";
    const stateOptions = element("div", "policy-state-options");
    stateOptions.tabIndex = 0;
    stateOptions.setAttribute("role", "group");
    stateOptions.setAttribute("aria-label", "Select states or the District of Columbia");
    statesField.append(coverage, stateOptions);

    const factsField = element("fieldset", "policy-group");
    factsField.append(element("legend", "", "Optional facts"));
    factsField.setAttribute("aria-describedby", "policy-fact-help");
    const factHelp = element("p", "policy-hint", "Unknown leaves a fact unanswered. Each Yes answer requires the corresponding check before publishing through a connected host.");
    factHelp.id = "policy-fact-help";
    factsField.append(factHelp);
    const search = element("input");
    search.type = "search";
    search.placeholder = "Filter by state or topic";
    search.setAttribute("aria-label", "Filter review questions");
    search.hidden = true;
    const matches = element("p", "policy-hint");
    matches.setAttribute("role", "status");
    factsField.append(search, matches);
    const factInputs = new Map();
    for (const [key, label] of Object.entries(factLabels)) {
      const field = element("label", "policy-fact");
      const select = element("select");
      for (const [value, name] of [["", "Unknown"], ["true", "Yes"], ["false", "No"]]) {
        const option = element("option", "", name);
        option.value = value;
        select.append(option);
      }
      field.append(element("span", "", label), select);
      factsField.append(field);
      factInputs.set(key, select);
    }

    const save = button("Save and check", true);
    save.type = "submit";
    form.append(statesField, factsField, save);
    config.append(configTitle, form);

    const scan = button("Check now");
    const acknowledge = button("Acknowledge document versions");
    const retry = button("Reload status");
    const scopeHelp = element("p", "policy-hint", "Acknowledgment records the visible document and guidance versions. Unavailable sources remain on hold. Review does not accept terms or authorize publication.");
    scopeHelp.id = "policy-ack-help";
    acknowledge.setAttribute("aria-describedby", scopeHelp.id);
    const actions = element("div", "policy-actions");
    actions.append(scan, acknowledge, retry);
    const pathHelp = element("p", "policy-hint");
    pathHelp.append("For provider terms, place an authorized copy in ", element("code", "", "policies/platforms/youtube_studio/terms.md"),
      ". Replace youtube_studio with the provider ID. Use privacy.md for the privacy policy.");
    const results = element("div", "policy-results");

    panel.append(title, intro, status, checked, scope, config, actions, scopeHelp, pathHelp, results, notice);
    const stateInputs = new Map();

    function isVisible() {
      return !panel.hidden && !document.hidden && (!tab || (!tab.hidden && tab.classList.contains("active")));
    }

    function setMessage(value, error = false) {
      notice.textContent = value;
      notice.classList.toggle("policy-error", error);
    }

    function updateControls() {
      const settingsAvailable = Boolean(snapshot);
      config.hidden = !settingsAvailable;
      statesField.disabled = busy;
      factsField.disabled = busy;
      scan.hidden = !snapshot?.enabled;
      scan.disabled = busy || dirty || loadFailed;
      acknowledge.hidden = !snapshot?.enabled;
      acknowledge.disabled = busy || dirty || loadFailed || !snapshot?.review_id;
      scopeHelp.hidden = acknowledge.hidden;
      save.disabled = busy || !settingsAvailable;
      retry.hidden = !loadFailed;
      retry.disabled = busy;
    }

    function filterQuestions() {
      const visible = [...factInputs].filter(([key, control]) =>
        !regions[key] || stateInputs.get(regions[key])?.checked || control.value);
      search.hidden = visible.length <= 6;
      if (search.hidden) search.value = "";
      const query = search.value.trim().toLowerCase();
      const shown = new Set(visible.filter(([key]) => {
        const code = regions[key] || "US";
        return [code, snapshot?.state_names[code], factLabels[key], key.replaceAll("_", " ")]
          .some((value) => value?.toLowerCase().includes(query));
      }).map(([key]) => key));
      for (const [key, control] of factInputs) {
        control.parentElement.hidden = !shown.has(key);
      }
      matches.textContent = query ? shown.size + " of " + visible.length + " questions shown. Hidden answers are kept." : "";
    }

    search.addEventListener("input", filterQuestions);
    search.addEventListener("keydown", (event) => {
      if (event.key === "Enter") event.preventDefault();
    });

    function populateForm(data) {
      configTitle.textContent = data.enabled ? "Edit review settings" : "Configure policy review";
      save.textContent = data.enabled ? "Save and check" : "Enable and check";
      const selected = new Set(data.states);
      const items = Object.entries(data.state_names).sort(([, first], [, second]) => first.localeCompare(second));
      stateInputs.clear();
      stateOptions.replaceChildren();
      for (const [code, name] of items) {
        const label = element("label", "policy-state-option");
        const checkbox = element("input");
        checkbox.type = "checkbox";
        checkbox.value = code;
        checkbox.checked = selected.has(code);
        const available = Object.values(regions).includes(code);
        label.append(checkbox, element("span", "", available ? name : name + " (no local guidance)"));
        stateOptions.append(label);
        stateInputs.set(code, checkbox);
      }
      for (const [key, input] of factInputs) input.value = data.facts[key] == null ? "" : String(data.facts[key]);
      filterQuestions();
    }

    function clearResults(text) {
      status.textContent = text;
      checked.textContent = "";
      scope.textContent = "";
      results.replaceChildren();
    }

    function resultList(titleText, items, makeRow) {
      if (!items.length) return;
      const section = element("section", "policy-group");
      const list = element("ul", "policy-list");
      for (const item of items) list.append(makeRow(item));
      section.append(element("h3", "", titleText), list);
      results.append(section);
    }

    function render(data) {
      const empty = data.status === "OBSERVED" && !data.documents.length && !data.sources.length;
      clearResults(empty ? "No recognized policy documents found in the selected folders" : statuses[data.status]);
      acknowledge.textContent = data.updates.length ? "Acknowledge document and guidance versions" : "Acknowledge document versions";
      if (data.checked_at) {
        const date = new Date(data.checked_at);
        if (!Number.isNaN(date.getTime())) {
          const time = element("time", "", date.toLocaleString());
          time.dateTime = date.toISOString();
          checked.append("Last local check ", time);
        }
      }
      const names = (states) => states.map((code) => data.state_names[code] || code).join(", ");
      if (data.states.length) {
        scope.append("Selected: " + names(data.states) + ".");
        if (data.unsupported.length) {
          scope.append(" Local guidance unavailable for " + names(data.unsupported) + ".");
        }
      }
      resultList("Local policy documents", data.documents, (item) => {
        const row = element("li", "policy-row");
        const heading = element("div", "policy-actions policy-row-heading");
        heading.append(element("strong", "", item.path));
        if (Object.hasOwn(events, item.event)) heading.append(element("span", "policy-event", events[item.event]));
        const description = [item.provider, item.kind, ...(Array.isArray(item.topics) ? item.topics : [])].filter(Boolean);
        row.append(heading);
        if (description.length) row.append(element("p", "policy-hint", description.join(" · ")));
        if (item.sha256) row.append(element("p", "policy-digest", "SHA-256 " + item.sha256));
        return row;
      });
      resultList("Guidance and sources", data.guidance, (item) => {
        const row = element("li", "policy-row");
        row.append(element("h4", "", item.title), element("p", "policy-hint", item.detail));
        if (item.draft && !data.drafts.length) {
          const draft = element("details", "policy-draft");
          draft.append(element("summary", "", "Suggested wording to verify"),
            element("p", "", item.draft),
            element("p", "policy-hint", "Replace the placeholders with verified facts. This draft stays here."));
          row.append(draft);
        }
        const link = sourceLink(item);
        if (link) row.append(link);
        return row;
      });
      const extra = element("div", "");
      results.append(extra);
      window.renderPolicySources(extra, data, refresh);
    }

    async function refresh(payload) {
      if (busy || !isVisible()) return;
      const previousFocus = document.activeElement;
      busy = true;
      refreshPending = false;
      clearResults(payload ? "Updating local review…" : "Loading local status…");
      setMessage("");
      updateControls();
      try {
        let options;
        if (payload) {
          const response = await fetch("/api/bootstrap-meta", { cache: "no-store" });
          if (!response.ok) throw new Error("Studio could not prepare the policy review update.");
          const { csrf_token: token } = await response.json();
          if (typeof token !== "string" || !token) throw new Error("Studio could not prepare the policy review update.");
          options = {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token },
            body: JSON.stringify(payload),
          };
        }
        const data = await requestSnapshot(options);
        const settingsChanged = dirty && !payload && snapshot?.revision !== data.revision;
        snapshot = data;
        loadFailed = false;
        if (payload?.action === "save" || settingsChanged) dirty = false;
        if (dirty) {
          clearResults("Settings have unsaved changes");
        } else {
          populateForm(data);
          render(data);
        }
        if (payload) document.dispatchEvent(new Event("compliahead-review-changed"));
        if (payload?.action === "acknowledge") setMessage("Local document versions acknowledged.");
        if (payload?.action === "save") setMessage("Policy review settings saved.");
        if (payload?.action === "link") setMessage("Local copy linked. Review its version before publishing.");
        if (settingsChanged) setMessage("The saved settings changed while you were editing. Studio has loaded the latest settings.");
      } catch (error) {
        loadFailed = true;
        clearResults("Local status unavailable");
        setMessage(error.message, true);
      } finally {
        busy = false;
        updateControls();
        if (refreshPending && isVisible()) {
          void refresh();
        } else if (isVisible() && document.activeElement === document.body && panel.contains(previousFocus)) {
          if (!previousFocus.disabled && !previousFocus.hidden) previousFocus.focus();
          else if (!retry.hidden) retry.focus();
          else if (!config.hidden) configTitle.focus();
        }
      }
    }

    form.addEventListener("change", (event) => {
      if (event.target === search) return;
      if (event.target.type === "checkbox") search.value = "";
      dirty = true;
      filterQuestions();
      clearResults("Settings have unsaved changes");
      setMessage("Save and check to view results for these settings.");
      updateControls();
    });
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const states = [...stateInputs.values()].filter((input) => input.checked).map((input) => input.value);
      const facts = Object.fromEntries([...factInputs].map(([key, input]) => [
        key, input.value === "" ? null : input.value === "true",
      ]));
      void refresh({ action: "save", states, facts, revision: snapshot?.revision ?? null });
    });
    scan.addEventListener("click", () => void refresh({ action: "scan", revision: snapshot?.revision ?? null }));
    acknowledge.addEventListener("click", () => {
      if (!acknowledge.disabled) void refresh({ action: "acknowledge", review_id: snapshot.review_id });
    });
    retry.addEventListener("click", () => void refresh());

    function followTab() {
      const visible = isVisible();
      if (visible && !wasVisible) {
        if (busy) refreshPending = true;
        else void refresh();
      }
      wasVisible = visible;
    }

    const observer = new MutationObserver(followTab);
    if (tab) observer.observe(tab, { attributes: true, attributeFilter: ["class", "hidden"] });
    observer.observe(panel, { attributes: true, attributeFilter: ["hidden"] });
    document.addEventListener("visibilitychange", followTab);
    updateControls();
    followTab();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
}());
