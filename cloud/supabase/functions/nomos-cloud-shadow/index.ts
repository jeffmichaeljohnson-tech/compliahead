// Nomos-42 Sovereign Cloud Shadow Edge Function (`cloud/supabase/functions/nomos-cloud-shadow/index.ts`)
// Deno WebCrypto HMAC-SHA256 + Braid-Merkle Epoch Rollup Verifier + $0.00/mo 80% Soft-Cap Guard.

export interface BraidEpochPayload {
  node_hash: string;
  device_id: string;
  device_epoch_seq: number;
  parent_hashes: string[];
  epoch_merkle_root: string;
  events_rolled_up: number;
  timestamp_ns: number | bigint;
  hmac_sig: string;
  utilization_ratio?: number;
}

const SOFT_CAP_RATIO = 0.80;
const FREE_TIER_DB_BYTES = 500 * 1024 * 1024;
const FREE_TIER_EDGE_INVOCATIONS = 500_000;
const FREE_TIER_EGRESS_BYTES = 5 * 1024 * 1024 * 1024;
const MAX_REQUEST_BYTES = 65_536;
const MAX_TRACKED_NODES = 10_000;
const HEX64_RE = /^[0-9a-f]{64}$/;
const RAW_TIMESTAMP_NS_RE = /"timestamp_ns"\s*:\s*([^\s,}\]]+)/g;
const UINT_DIGITS_RE = /^[0-9]+$/;

let serverDbBytesUsed = 0;
let serverInvocationsUsed = 0;
let serverEgressBytesUsed = 0;
const deviceSeqSeen = new Map<string, string>();
const acceptedNodes = new Set<string>();

export function resetEdgeShadowStateForTests(): void {
  serverDbBytesUsed = 0;
  serverInvocationsUsed = 0;
  serverEgressBytesUsed = 0;
  deviceSeqSeen.clear();
  acceptedNodes.clear();
}

function escapeJsonAsciiString(val: string): string {
  const jsonQuoted = JSON.stringify(val);
  let out = "";
  for (let i = 0; i < jsonQuoted.length; i++) {
    const code = jsonQuoted.charCodeAt(i);
    if (code <= 0x7f) {
      out += jsonQuoted[i];
    } else {
      out += "\\u" + code.toString(16).padStart(4, "0");
    }
  }
  return out;
}

function extractExactTimestampNs(rawText: string): bigint | null {
  const matches = Array.from(rawText.matchAll(RAW_TIMESTAMP_NS_RE));
  if (matches.length !== 1) {
    return null;
  }
  const rawLiteral = matches[0][1];
  if (!UINT_DIGITS_RE.test(rawLiteral)) {
    return null;
  }
  try {
    return BigInt(rawLiteral);
  } catch {
    return null;
  }
}

async function sha256Hex(messageUtf8: string): Promise<string> {
  const enc = new TextEncoder();
  const digestBuf = await crypto.subtle.digest("SHA-256", enc.encode(messageUtf8));
  return Array.from(new Uint8Array(digestBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacSha256Hex(secretUtf8: string, messageUtf8: string): Promise<string> {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(secretUtf8),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(messageUtf8));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function jsonResponse(payload: Record<string, unknown>, status: number, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json", ...(extraHeaders || {}) }
  });
}

export async function handleBraidEpochSync(
  req: Request,
  clusterSecret: string
): Promise<Response> {
  if (req.method !== "POST") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405);
  }
  if (typeof clusterSecret !== "string" || clusterSecret.length < 16) {
    return jsonResponse({ accepted: false, error: "CLUSTER_SECRET_TOO_SHORT" }, 500);
  }

  const rawText = await req.text();
  const rawByteLen = new TextEncoder().encode(rawText).byteLength;
  if (rawByteLen === 0 || rawByteLen > MAX_REQUEST_BYTES) {
    return jsonResponse({ accepted: false, error: "PAYLOAD_SIZE_OUT_OF_BOUNDS" }, 413);
  }

  let body: BraidEpochPayload;
  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse({ accepted: false, error: "INVALID_JSON_OBJECT" }, 400);
    }
    body = parsed as BraidEpochPayload;
  } catch {
    return jsonResponse({ accepted: false, error: "MALFORMED_JSON_BODY" }, 400);
  }

  // 1. Authenticate HMAC-SHA256 FIRST before inspecting untrusted quota/DAG fields
  const nodeHash = typeof body.node_hash === "string" ? body.node_hash.toLowerCase() : "";
  const hmacSig = typeof body.hmac_sig === "string" ? body.hmac_sig.toLowerCase() : "";
  if (!HEX64_RE.test(nodeHash) || !HEX64_RE.test(hmacSig)) {
    return jsonResponse({ accepted: false, error: "BRAID_HMAC_VERIFICATION_FAILED" }, 401);
  }
  const expectedSig = await hmacSha256Hex(clusterSecret, nodeHash);
  if (!timingSafeHexEqual(hmacSig, expectedSig)) {
    return jsonResponse({ accepted: false, error: "BRAID_HMAC_VERIFICATION_FAILED" }, 401);
  }

  // 2. Validate structural schema & exact BigInt nanosecond timestamp
  const merkleRoot = typeof body.epoch_merkle_root === "string" ? body.epoch_merkle_root.toLowerCase() : "";
  if (!HEX64_RE.test(merkleRoot)) {
    return jsonResponse({ accepted: false, error: "INVALID_NODE_OR_MERKLE_HASH" }, 400);
  }
  if (typeof body.device_id !== "string" || body.device_id.trim().length === 0) {
    return jsonResponse({ accepted: false, error: "INVALID_DEVICE_ID" }, 400);
  }
  if (typeof body.device_epoch_seq !== "number" || !Number.isSafeInteger(body.device_epoch_seq) || body.device_epoch_seq < 1) {
    return jsonResponse({ accepted: false, error: "INVALID_DEVICE_EPOCH_SEQ" }, 400);
  }
  if (typeof body.events_rolled_up !== "number" || !Number.isSafeInteger(body.events_rolled_up) || body.events_rolled_up < 0) {
    return jsonResponse({ accepted: false, error: "INVALID_EVENTS_ROLLED_UP" }, 400);
  }
  if (!Array.isArray(body.parent_hashes) || !body.parent_hashes.every((p) => typeof p === "string" && HEX64_RE.test(p))) {
    return jsonResponse({ accepted: false, error: "INVALID_PARENT_HASHES" }, 400);
  }
  const timestampNs = extractExactTimestampNs(rawText);
  if (timestampNs === null || timestampNs < 0n) {
    return jsonResponse({ accepted: false, error: "INVALID_TIMESTAMP_NS" }, 400);
  }

  // 3. Unconditionally recompute canonical body SHA-256 (preserving >2^53-1 BigInt timestamp_ns)
  const sortedParents = [...new Set(body.parent_hashes)].sort();
  const canonical =
    `{"device_epoch_seq":${body.device_epoch_seq},` +
    `"device_id":${escapeJsonAsciiString(body.device_id)},` +
    `"epoch_merkle_root":${escapeJsonAsciiString(merkleRoot)},` +
    `"events_rolled_up":${body.events_rolled_up},` +
    `"parent_hashes":[${sortedParents.map(escapeJsonAsciiString).join(",")}],` +
    `"timestamp_ns":${timestampNs.toString()}}`;
  const recomputedHash = await sha256Hex(canonical);
  if (!timingSafeHexEqual(nodeHash, recomputedHash)) {
    return jsonResponse({ accepted: false, error: "BRAID_NODE_HASH_PAYLOAD_MISMATCH" }, 400);
  }

  // 4. Server-side F35 Equivocation / Split-Brain check & idempotent duplicate handling
  const seqKey = `${body.device_id}\x00${body.device_epoch_seq}`;
  const prevHash = deviceSeqSeen.get(seqKey);
  if (prevHash !== undefined && prevHash !== nodeHash) {
    return jsonResponse({ accepted: false, error: "F35_EQUIVOCATION_SPLIT_BRAIN_DETECTED" }, 409);
  }
  if (acceptedNodes.has(nodeHash)) {
    return jsonResponse(
      {
        accepted: true,
        duplicate: true,
        node_hash: nodeHash,
        epoch_merkle_root: merkleRoot,
        events_rolled_up: body.events_rolled_up,
        estimated_monthly_cost_usd: 0.0
      },
      200,
      { "Content-Security-Policy": "default-src 'none'" }
    );
  }

  // 5. Server-side + client-reported 80% Soft-Cap Quota Tripwire (Math.max)
  const clientRatio = body.utilization_ratio ?? 0;
  if (typeof clientRatio !== "number" || !Number.isFinite(clientRatio) || clientRatio < 0) {
    return jsonResponse({ accepted: false, error: "INVALID_UTILIZATION_RATIO" }, 400);
  }
  const payloadBytes = Math.max(256, rawByteLen);
  const serverPeakRatio = Math.max(
    (serverDbBytesUsed + payloadBytes) / FREE_TIER_DB_BYTES,
    (serverInvocationsUsed + 1) / FREE_TIER_EDGE_INVOCATIONS,
    (serverEgressBytesUsed + payloadBytes) / FREE_TIER_EGRESS_BYTES
  );
  const effectiveRatio = Math.max(clientRatio, serverPeakRatio);
  if (effectiveRatio >= SOFT_CAP_RATIO) {
    return jsonResponse(
      {
        accepted: false,
        operating_mode: "LOCAL_ONLY_SOVEREIGN_MODE",
        reason: "F55_FREE_TIER_80_PERCENT_SOFT_CAP_TRIPWIRE"
      },
      429
    );
  }

  if (deviceSeqSeen.size >= MAX_TRACKED_NODES) {
    const oldestKey = deviceSeqSeen.keys().next().value;
    if (oldestKey !== undefined) {
      deviceSeqSeen.delete(oldestKey);
    }
  }
  if (acceptedNodes.size >= MAX_TRACKED_NODES) {
    const oldestNode = acceptedNodes.values().next().value;
    if (oldestNode !== undefined) {
      acceptedNodes.delete(oldestNode);
    }
  }
  deviceSeqSeen.set(seqKey, nodeHash);
  acceptedNodes.add(nodeHash);
  serverDbBytesUsed += payloadBytes;
  serverInvocationsUsed += 1;
  serverEgressBytesUsed += payloadBytes;

  return jsonResponse(
    {
      accepted: true,
      duplicate: false,
      node_hash: nodeHash,
      epoch_merkle_root: merkleRoot,
      events_rolled_up: body.events_rolled_up,
      estimated_monthly_cost_usd: 0.0
    },
    200,
    { "Content-Security-Policy": "default-src 'none'" }
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Durable persistence: `handleBraidEpochSync` authenticates and validates first; an accepted, non-duplicate node is
// then written through `public.ingest_zk_shadow_node` (migrations/001_zk_braid_shadow_rls.sql), which enforces
// `seq_no > last_seq` and the 450 MiB database cap in one transaction, so both hold across edge cold starts.
// ---------------------------------------------------------------------------------------------------------------

export interface ShadowNodeRecord {
  node_hash: string;
  device_id: string;
  seq_no: number;
  parent_hashes: string[];
  epoch_merkle_root: string;
  events_rolled_up: number;
  timestamp_ns: string;
  payload_bytes: number;
}

export interface ShadowPersistResult {
  accepted: boolean;
  duplicate?: boolean;
  error?: string;
  reason?: string;
  operating_mode?: string;
}

export interface ShadowPersistenceStore {
  ingestNode(record: ShadowNodeRecord): Promise<ShadowPersistResult>;
}

export const DB_HARD_CAP_BYTES = 471_859_200;
const PERSIST_TIMEOUT_MS = 8_000;
const RPC_PATH = "/rest/v1/rpc/ingest_zk_shadow_node";

export class SupabaseRestRpcStore implements ShadowPersistenceStore {
  readonly rpcUrl: string;
  private readonly serviceRoleKey: string;
  private readonly fetchImpl: typeof fetch;

  constructor(supabaseUrl: string, serviceRoleKey: string, fetchImpl?: typeof fetch) {
    let base: URL;
    try {
      base = new URL(supabaseUrl);
    } catch {
      throw new Error("SUPABASE_URL_INVALID");
    }
    if (base.protocol !== "https:" || base.username !== "" || base.password !== "" || base.search !== "" || base.hash !== "") {
      throw new Error("SUPABASE_URL_MUST_BE_PLAIN_HTTPS");
    }
    if (typeof serviceRoleKey !== "string" || serviceRoleKey.length < 20) {
      throw new Error("SUPABASE_SERVICE_ROLE_KEY_MISSING");
    }
    this.rpcUrl = `https://${base.host}${RPC_PATH}`;
    this.serviceRoleKey = serviceRoleKey;
    this.fetchImpl = fetchImpl ?? ((input, init) => fetch(input, init));
  }

  async ingestNode(record: ShadowNodeRecord): Promise<ShadowPersistResult> {
    const doFetch = this.fetchImpl;
    const res = await doFetch(this.rpcUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: this.serviceRoleKey,
        Authorization: `Bearer ${this.serviceRoleKey}`
      },
      body: JSON.stringify({
        p_node_hash: record.node_hash,
        p_device_id: record.device_id,
        p_seq_no: record.seq_no,
        p_parent_hashes: record.parent_hashes,
        p_epoch_merkle_root: record.epoch_merkle_root,
        p_events_rolled_up: record.events_rolled_up,
        p_timestamp_ns: record.timestamp_ns,
        p_payload_bytes: record.payload_bytes
      }),
      signal: AbortSignal.timeout(PERSIST_TIMEOUT_MS)
    });
    if (!res.ok) {
      return { accepted: false, error: `PERSISTENCE_HTTP_${res.status}` };
    }
    const parsed: unknown = await res.json();
    if (!parsed || typeof parsed !== "object" || typeof (parsed as ShadowPersistResult).accepted !== "boolean") {
      return { accepted: false, error: "PERSISTENCE_MALFORMED_RESPONSE" };
    }
    return parsed as ShadowPersistResult;
  }
}

// Nodes whose durable write has not finished; a duplicate of one of these is not yet safe to acknowledge.
const inFlightNodes = new Set<string>();

async function readBoundedBodyText(req: Request, maxBytes: number): Promise<string | null> {
  if (req.body === null) {
    return "";
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function forgetAcceptedNode(seqKey: string, nodeHash: string, payloadBytes: number): void {
  if (deviceSeqSeen.get(seqKey) === nodeHash) {
    deviceSeqSeen.delete(seqKey);
  }
  if (acceptedNodes.delete(nodeHash)) {
    serverDbBytesUsed = Math.max(0, serverDbBytesUsed - payloadBytes);
    serverInvocationsUsed = Math.max(0, serverInvocationsUsed - 1);
    serverEgressBytesUsed = Math.max(0, serverEgressBytesUsed - payloadBytes);
  }
}

function persistRejectionStatus(result: ShadowPersistResult): number {
  if (result.operating_mode === "LOCAL_ONLY_SOVEREIGN_MODE") {
    return 429;
  }
  if (result.error === "F35_EQUIVOCATION_SPLIT_BRAIN_DETECTED" || result.error === "STALE_DEVICE_EPOCH_SEQ") {
    return 409;
  }
  return typeof result.error === "string" && result.error.startsWith("PERSISTENCE_") ? 503 : 400;
}

export interface EdgeHttpHandlerOptions {
  clusterSecret: string;
  store?: ShadowPersistenceStore | null;
  requirePersistence?: boolean;
}

export function createEdgeHttpHandler(options: EdgeHttpHandlerOptions): (req: Request) => Promise<Response> {
  const store = options.store ?? null;
  const requirePersistence = options.requirePersistence ?? store !== null;
  return async (req: Request): Promise<Response> => {
    if (req.method !== "POST") {
      return handleBraidEpochSync(req, options.clusterSecret);
    }
    if (requirePersistence && store === null) {
      return jsonResponse({ accepted: false, error: "PERSISTENCE_NOT_CONFIGURED" }, 503);
    }
    const declaredLen = Number(req.headers.get("content-length") ?? "0");
    if (Number.isFinite(declaredLen) && declaredLen > MAX_REQUEST_BYTES) {
      return jsonResponse({ accepted: false, error: "PAYLOAD_SIZE_OUT_OF_BOUNDS" }, 413);
    }
    const bodyText = await readBoundedBodyText(req, MAX_REQUEST_BYTES);
    if (bodyText === null) {
      return jsonResponse({ accepted: false, error: "PAYLOAD_SIZE_OUT_OF_BOUNDS" }, 413);
    }
    const verdict = await handleBraidEpochSync(
      new Request(req.url, { method: "POST", headers: req.headers, body: bodyText }),
      options.clusterSecret
    );
    if (store === null || verdict.status !== 200) {
      return verdict;
    }
    const outcome = (await verdict.clone().json()) as Record<string, unknown>;
    if (outcome.accepted === true && outcome.duplicate === true && inFlightNodes.has(String(outcome.node_hash))) {
      return jsonResponse({ accepted: false, error: "PERSISTENCE_IN_FLIGHT_RETRY" }, 503, { "Retry-After": "1" });
    }
    if (outcome.accepted !== true || outcome.duplicate === true) {
      return verdict;
    }

    const body = JSON.parse(bodyText) as BraidEpochPayload;
    const nodeHash = String(outcome.node_hash);
    const seqKey = `${body.device_id}\x00${body.device_epoch_seq}`;
    const payloadBytes = Math.max(256, new TextEncoder().encode(bodyText).byteLength);
    const exactTs = extractExactTimestampNs(bodyText);
    const record: ShadowNodeRecord = {
      node_hash: nodeHash,
      device_id: body.device_id,
      seq_no: body.device_epoch_seq,
      parent_hashes: [...new Set(body.parent_hashes)].sort(),
      epoch_merkle_root: String(outcome.epoch_merkle_root),
      events_rolled_up: body.events_rolled_up,
      timestamp_ns: exactTs === null ? "" : exactTs.toString(),
      payload_bytes: payloadBytes
    };

    let persisted: ShadowPersistResult;
    inFlightNodes.add(nodeHash);
    try {
      persisted = await store.ingestNode(record);
    } catch {
      persisted = { accepted: false, error: "PERSISTENCE_UNAVAILABLE" };
    } finally {
      inFlightNodes.delete(nodeHash);
    }
    if (persisted.accepted !== true) {
      forgetAcceptedNode(seqKey, nodeHash, payloadBytes);
      return jsonResponse(
        {
          accepted: false,
          error: persisted.error ?? persisted.reason ?? "PERSISTENCE_REJECTED",
          operating_mode: persisted.operating_mode ?? "LOCAL_ONLY_SOVEREIGN_MODE"
        },
        persistRejectionStatus(persisted)
      );
    }
    return jsonResponse(
      { ...outcome, duplicate: persisted.duplicate === true, persisted: true },
      200,
      { "Content-Security-Policy": "default-src 'none'" }
    );
  };
}

export interface DenoServeRuntime {
  serve?: (handler: (req: Request) => Promise<Response>) => unknown;
  env?: { get(key: string): string | undefined };
}

function readEnv(runtime: DenoServeRuntime, key: string): string {
  try {
    return runtime.env?.get(key) ?? "";
  } catch {
    return "";
  }
}

/** `NOMOS_CLUSTER_SECRET`, falling back to `NOMOS_BRAID_CLUSTER_SECRET`; surrounding whitespace is removed. */
export function resolveClusterSecret(runtime: DenoServeRuntime | undefined): string {
  if (!runtime) return "";
  return (readEnv(runtime, "NOMOS_CLUSTER_SECRET").trim() || readEnv(runtime, "NOMOS_BRAID_CLUSTER_SECRET").trim());
}

const denoRuntime = (globalThis as unknown as { Deno?: DenoServeRuntime }).Deno;
const isEntryModule = (import.meta as ImportMeta & { main?: boolean }).main === true;
if (denoRuntime && typeof denoRuntime.serve === "function" && (isEntryModule || readEnv(denoRuntime, "SUPABASE_URL") !== "")) {
  const supabaseUrl = readEnv(denoRuntime, "SUPABASE_URL");
  const serviceRoleKey = readEnv(denoRuntime, "SUPABASE_SERVICE_ROLE_KEY");
  let store: ShadowPersistenceStore | null = null;
  try {
    store = supabaseUrl && serviceRoleKey ? new SupabaseRestRpcStore(supabaseUrl, serviceRoleKey) : null;
  } catch {
    store = null;
  }
  denoRuntime.serve(
    createEdgeHttpHandler({
      clusterSecret: resolveClusterSecret(denoRuntime),
      store,
      requirePersistence: true
    })
  );
}
