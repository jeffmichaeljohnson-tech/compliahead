# CompliAhead Raycast Extension

Commands and Raycast AI tools for deterministic ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF, C2PA, and Class 9/42 IPA brand clearance checks.

- **Commands:** `check-compliance`, `open-compliance-studio`, `open-os-layer`
- **AI Tools:** `check-compliance-gaps`, `vet-brand-name`

## Requirements

- macOS with Raycast.
- A local CompliAhead checkout or install; every command runs the CLI locally with `python3 -I`. No data leaves the machine.

## Layout

- `src/*.js` and `src/tools/*.js`: the reviewed CommonJS command and tool modules.
- `tsconfig.json` and `raycast-env.d.ts`: TypeScript configuration and the declarations `ray build` generates from `package.json`.
- `CHANGELOG.md`: Raycast Store changelog.

## Raycast Store submission bundle

```bash
python3 -I ./compliahead dist
```

The build writes `.nomos42_data/dist/compliahead-raycast-store-23.0.1.zip`. In that bundle each command and tool has a TypeScript entry point (`src/<name>.tsx`, `src/tools/<name>.tsx`) that re-exports the default of the matching module, copied unchanged to `src/js/`.

## Development

```bash
npm install
npm run dev
```
