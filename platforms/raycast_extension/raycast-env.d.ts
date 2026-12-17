/// <reference types="@raycast/api">

/*
 * Mirrors the declarations `ray build` generates from package.json.
 * Regenerate with `ray build` after changing commands, tools or preferences in package.json.
 */

/* eslint-disable @typescript-eslint/ban-types */

type ExtensionPreferences = {};

/** Preferences accessible in all the extension's commands */
declare type Preferences = ExtensionPreferences;

declare namespace Preferences {
  /** Preferences accessible in the `check-compliance` command */
  export type CheckCompliance = ExtensionPreferences & {};
  /** Preferences accessible in the `open-compliance-studio` command */
  export type OpenComplianceStudio = ExtensionPreferences & {};
  /** Preferences accessible in the `open-os-layer` command */
  export type OpenOsLayer = ExtensionPreferences & {};
  /** Preferences accessible in the `check-compliance-gaps` tool */
  export type CheckComplianceGaps = ExtensionPreferences & {};
  /** Preferences accessible in the `vet-brand-name` tool */
  export type VetBrandName = ExtensionPreferences & {};
}

declare namespace Arguments {
  /** Arguments passed to the `check-compliance` command */
  export type CheckCompliance = {};
  /** Arguments passed to the `open-compliance-studio` command */
  export type OpenComplianceStudio = {};
  /** Arguments passed to the `open-os-layer` command */
  export type OpenOsLayer = {};
}
