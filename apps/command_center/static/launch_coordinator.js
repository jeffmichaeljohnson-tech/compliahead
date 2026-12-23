(function () {
  "use strict";
  const labels = {credited:"corrected credit", replacement:"replacement", original:"original", text:"text only"};
  function render(make, data, input, send, current, include) {
    const {revision, drafts, hints} = data.coordination;
    const copies = new Map(drafts.filter(include).map(row => [row.id, row]));
    const box = make("div", "", "launch-package");
    const summary = make("details");
    const count = copies.size;
    const title = count === 1 ? "1 local draft" : count + " local drafts";
    const previews = data.rows.filter(row => row.working_copy && row.status === "held" && !row.bundle).length;
    const heading = previews ? previews + (previews === 1 ? " working copy" : " working copies") +
      " · " + count + " available to download" : title;
    summary.append(make("summary", heading + " · " + data.rows.length +
      (data.rows.length === 1 ? " output reviewed" : " outputs reviewed")));
    data.rows.forEach((row, index) => {
      const copy = copies.get(row.id);
      const state = copy ? copy.member + " · " + labels[copy.kind] :
        input.software.includes(row.id) ? "Software check only" :
          drafts.some(item => item.id === row.id) ? "Set aside" :
            row.status === "checked" ? "No draft to copy" :
              row.working_copy ? "Working copy only" : "On hold";
      summary.append(make("p", (index+1) + ". " + row.label + " · " + state, "launch-note"));
    });
    box.append(summary);
    if (hints.includes("CREATOR_DESCRIPTION_REQUIRED")) {
      box.append(make("p", "Check the description and any creator line you selected before sharing.", "launch-note"));
    }
    const swaps = [...copies.values()].filter(row => row.kind === "replacement").length;
    if (swaps) box.append(make("p", "Check the fit of the proposed replacements below before using a copy.", "launch-note"));
    box.append(make("p", "Drafts are grouped by output number. The separate audit ZIP records local checks and fingerprints for all selected outputs, without names or content.", "launch-note"));
    const request = action => {
      const coordinate = {action, revision};
      if (action === "drafts") coordinate.outputs = Array.from(copies.keys());
      return send({...input, coordinate});
    };
    box.append(window.CompliAheadAuditPacket.controls(make, count ? "Download " + title : "", request, current));
    return box;
  }
  window.CompliAheadCoordinator = {render};
}());
