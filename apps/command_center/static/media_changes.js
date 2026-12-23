(function () {
  "use strict";
  function revision(media) {
    if (!media || !["ready", "partial", "inactive", "unavailable"].includes(media.status) ||
        typeof media.revision !== "string" || !/^[a-f0-9]{64}$/.test(media.revision)) throw Error();
    return media.revision;
  }

  // The id covers the file, its bytes and its related documents. Never match on name alone.
  function reconcile(data, previous, selected) {
    const version = revision(data.media);
    if (data.status !== data.media.status || !Array.isArray(data.files)) throw Error();
    const ids = new Set();
    for (const file of data.files) {
      if (typeof file.label !== "string" || typeof file.id !== "string" ||
          !/^[a-f0-9]{64}$/.test(file.id) || ids.has(file.id)) throw Error();
      ids.add(file.id);
    }
    const kept = selected.filter(id => ids.has(id));
    const lost = kept.length !== selected.length;
    const changed = previous !== version;
    let message = "";
    if (data.status !== "ready") message = "Media scan incomplete. Check folder access and the selected files.";
    else if (lost) message = "Selected media or its documents changed. Choose the current files before checking again.";
    else if (previous && changed) message = "Media list updated. New files are unselected.";
    return {version, kept, lost, changed, message};
  }

  // Read the list only when the current review detects a change. Discard an older
  // response if the creator edits the selection or a second change arrives.
  async function sync(media, previous, read, current) {
    if (media && revision(media) === previous) return null;
    const data = await read();
    if (!current()) return null;
    if (media && revision(data.media) !== revision(media)) throw Error();
    return data;
  }
  window.CompliAheadMediaChanges = {reconcile, sync};
})();
