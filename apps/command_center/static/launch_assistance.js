(function () {
  "use strict";
  const topics = {
    permissions:["Review media permissions", "project-media"],
    media:["Check media and documents", "project-media"],
    policies:["Review policies", "policy-review"],
    access:["Check destination access", "creator-connections"],
    credits:["Review required wording"],
    scope:["Review selected folders"],
    provenance:["Review media provenance", "project-media"],
    project:["Review project checks"]
  };
  function make(tag, text, style) {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = style || "";
    return node;
  }
  function summary(data) {
    const section = make("section", "", "launch-summary");
    section.setAttribute("aria-label", "Launch summary");
    const info = data.assistance;
    section.append(make("strong", data.checked + " of " + data.rows.length + " originals passed local checks"));
    const actions = [];
    if (info.existing) actions.push(info.existing + (info.existing === 1 ? " original already credited" : " originals already credited"));
    if (info.corrected) actions.push(info.corrected + (info.corrected === 1 ? " credit copy prepared" : " credit copies prepared"));
    if (info.alternatives) actions.push(info.alternatives + (info.alternatives === 1 ? " alternative found" : " alternatives found"));
    if (actions.length) section.append(make("p", actions.join(" · "), "launch-note"));
    for (const item of info.decisions) {
      const [text, target] = topics[item.topic] || topics.project;
      const labels = data.rows.filter(r => item.outputs.includes(r.id)).map(r => r.label);
      const group = make("details", "");
      group.append(make("summary", text + " · " + labels.length), make("p", labels.join(" · "), "launch-note"));
      if (target) {
        const go = make("button", text, "btn-secondary");
        go.type = "button";
        go.addEventListener("click", () => {
          const area = document.getElementById(target);
          if (!area) return;
          area.tabIndex = -1;
          area.focus({preventScroll:true});
          area.scrollIntoView({block:"start"});
        });
        group.append(go);
      }
      section.append(group);
    }
    return section;
  }
  function alternate(card, row, paused, change, download) {
    const option = row.alternative;
    const area = make("div", "", "launch-alternative");
    const toggle = make("button", "", "btn-secondary");
    toggle.type = "button";
    function draw() {
      area.replaceChildren();
      toggle.textContent = paused ? "Restore alternative" : "Undo alternative";
      toggle.setAttribute("aria-label", toggle.textContent + " for " + row.label);
      if (paused) area.append(make("strong", "Original kept · " + option.original));
      else {
        area.append(make("strong", "Local alternative · " + option.path),
          make("p", "Check the creative fit before use. The original " + option.original +
            " stays unchanged and on hold.", "launch-note"));
        for (const line of option.credits) area.append(make("p", line, "launch-wording"));
        area.append(download());
      }
      area.append(toggle);
    }
    toggle.addEventListener("click", () => {
      if (!toggle.isConnected || !change(!paused)) return;
      paused = !paused;
      draw();
      toggle.focus();
    });
    draw();
    card.append(area);
  }
  window.CompliAheadAssistance = {summary, alternate};
})();
