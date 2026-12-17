"use strict";

const OS_LAYER_DEFAULT_URL = "http://localhost:8432/os-layer";
const OS_LAYER_DEEP_LINK = "compliahead://studio?view=os-layer";

async function openOsLayer(options) {
  const opts = options && typeof options === "object" ? options : {};
  const useDeepLink = opts.preferDeepLink === true;
  const targetUrl = useDeepLink ? OS_LAYER_DEEP_LINK : OS_LAYER_DEFAULT_URL;

  let openedExternal = false;
  try {
    // eslint-disable-next-line global-require
    const raycastApi = require("@raycast/api");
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
    os_layer_url: OS_LAYER_DEFAULT_URL,
    target_url: targetUrl,
    deep_link: OS_LAYER_DEEP_LINK,
  };
}

module.exports = {
  openOsLayer,
  OS_LAYER_DEFAULT_URL,
  OS_LAYER_DEEP_LINK,
  default: openOsLayer,
};
