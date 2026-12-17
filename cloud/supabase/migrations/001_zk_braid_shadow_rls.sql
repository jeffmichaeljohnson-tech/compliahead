-- CompliAhead ZK Braid Cloud Shadow: append-only (WORM) node store, per-device watermarks, deny-all RLS,
-- and a transactional SECURITY DEFINER ingest function used by `functions/nomos-cloud-shadow/index.ts`.
-- Rows hold only HMAC-authenticated hashes and counters; no event content is stored.

BEGIN;

CREATE TABLE IF NOT EXISTS public.zk_shadow_nodes (
  node_hash          text        PRIMARY KEY CHECK (node_hash ~ '^[0-9a-f]{64}$'),
  device_id          text        NOT NULL CHECK (length(device_id) BETWEEN 1 AND 256),
  seq_no             bigint      NOT NULL CHECK (seq_no >= 1),
  parent_hashes      text[]      NOT NULL DEFAULT '{}',
  epoch_merkle_root  text        NOT NULL CHECK (epoch_merkle_root ~ '^[0-9a-f]{64}$'),
  events_rolled_up   bigint      NOT NULL CHECK (events_rolled_up >= 0),
  timestamp_ns       numeric(40, 0) NOT NULL CHECK (timestamp_ns >= 0),
  payload_bytes      integer     NOT NULL CHECK (payload_bytes BETWEEN 1 AND 65536),
  ingested_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT zk_shadow_nodes_device_seq_unique UNIQUE (device_id, seq_no)
);

CREATE TABLE IF NOT EXISTS public.zk_device_watermarks (
  device_id   text        PRIMARY KEY CHECK (length(device_id) BETWEEN 1 AND 256),
  last_seq    bigint      NOT NULL CHECK (last_seq >= 1),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

-- WORM: shadow nodes are tamper-evident and append-only. UPDATE, DELETE and TRUNCATE are refused.
CREATE OR REPLACE FUNCTION public.zk_shadow_nodes_worm_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'WORM_IMMUTABLE_VIOLATION: % on public.zk_shadow_nodes is not permitted', TG_OP
    USING ERRCODE = 'P0001';
END;
$$;

DROP TRIGGER IF EXISTS zk_shadow_nodes_worm_row ON public.zk_shadow_nodes;
CREATE TRIGGER zk_shadow_nodes_worm_row
  BEFORE UPDATE OR DELETE ON public.zk_shadow_nodes
  FOR EACH ROW EXECUTE FUNCTION public.zk_shadow_nodes_worm_guard();

DROP TRIGGER IF EXISTS zk_shadow_nodes_worm_truncate ON public.zk_shadow_nodes;
CREATE TRIGGER zk_shadow_nodes_worm_truncate
  BEFORE TRUNCATE ON public.zk_shadow_nodes
  FOR EACH STATEMENT EXECUTE FUNCTION public.zk_shadow_nodes_worm_guard();

-- Watermarks only move forward and are never deleted.
CREATE OR REPLACE FUNCTION public.zk_device_watermarks_monotonic_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
    RAISE EXCEPTION 'WORM_IMMUTABLE_VIOLATION: % on public.zk_device_watermarks is not permitted', TG_OP
      USING ERRCODE = 'P0001';
  END IF;
  IF NEW.device_id IS DISTINCT FROM OLD.device_id OR NEW.last_seq <= OLD.last_seq THEN
    RAISE EXCEPTION 'WORM_IMMUTABLE_VIOLATION: watermark for % must strictly increase', OLD.device_id
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zk_device_watermarks_monotonic_row ON public.zk_device_watermarks;
CREATE TRIGGER zk_device_watermarks_monotonic_row
  BEFORE UPDATE OR DELETE ON public.zk_device_watermarks
  FOR EACH ROW EXECUTE FUNCTION public.zk_device_watermarks_monotonic_guard();

DROP TRIGGER IF EXISTS zk_device_watermarks_worm_truncate ON public.zk_device_watermarks;
CREATE TRIGGER zk_device_watermarks_worm_truncate
  BEFORE TRUNCATE ON public.zk_device_watermarks
  FOR EACH STATEMENT EXECUTE FUNCTION public.zk_device_watermarks_monotonic_guard();

-- Deny-all by default: RLS on, no policies, and no table privileges for any API role. Supabase grants table
-- privileges to anon, authenticated and service_role by default; service_role also bypasses RLS, so it is revoked
-- too. Every write goes through public.ingest_zk_shadow_node, which runs as the table owner.
ALTER TABLE public.zk_shadow_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.zk_device_watermarks ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.zk_shadow_nodes FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON TABLE public.zk_device_watermarks FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.zk_shadow_nodes_worm_guard() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.zk_device_watermarks_monotonic_guard() FROM PUBLIC, anon, authenticated, service_role;

-- Transactional ingest. Enforces seq_no > last_seq per device and a 471859200-byte (450 MiB) database cap.
-- The cap is read from the database on every call, so it holds across edge cold starts.
CREATE OR REPLACE FUNCTION public.ingest_zk_shadow_node(
  p_node_hash         text,
  p_device_id         text,
  p_seq_no            bigint,
  p_parent_hashes     text[],
  p_epoch_merkle_root text,
  p_events_rolled_up  bigint,
  p_timestamp_ns      text,
  p_payload_bytes     integer
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  c_db_cap_bytes CONSTANT bigint := 471859200;
  v_last_seq     bigint;
  v_existing     public.zk_shadow_nodes%ROWTYPE;
  v_used_bytes   bigint;
  v_row_bytes    bigint;
BEGIN
  IF p_node_hash IS NULL OR p_node_hash !~ '^[0-9a-f]{64}$'
     OR p_epoch_merkle_root IS NULL OR p_epoch_merkle_root !~ '^[0-9a-f]{64}$' THEN
    RETURN jsonb_build_object('accepted', false, 'error', 'INVALID_NODE_OR_MERKLE_HASH');
  END IF;
  IF p_device_id IS NULL OR length(btrim(p_device_id)) = 0 OR length(p_device_id) > 256 THEN
    RETURN jsonb_build_object('accepted', false, 'error', 'INVALID_DEVICE_ID');
  END IF;
  IF p_seq_no IS NULL OR p_seq_no < 1 OR p_events_rolled_up IS NULL OR p_events_rolled_up < 0 THEN
    RETURN jsonb_build_object('accepted', false, 'error', 'INVALID_DEVICE_EPOCH_SEQ');
  END IF;
  IF p_timestamp_ns IS NULL OR p_timestamp_ns !~ '^[0-9]{1,39}$' THEN
    RETURN jsonb_build_object('accepted', false, 'error', 'INVALID_TIMESTAMP_NS');
  END IF;
  IF p_payload_bytes IS NULL OR p_payload_bytes < 1 OR p_payload_bytes > 65536 THEN
    RETURN jsonb_build_object('accepted', false, 'error', 'PAYLOAD_SIZE_OUT_OF_BOUNDS');
  END IF;
  IF p_parent_hashes IS NULL OR cardinality(p_parent_hashes) > 512 OR EXISTS (SELECT 1 FROM unnest(p_parent_hashes) AS ph WHERE ph IS NULL OR ph !~ '^[0-9a-f]{64}$') THEN
    RETURN jsonb_build_object('accepted', false, 'error', 'INVALID_PARENT_HASHES');
  END IF;

  -- One ingest at a time: the cap check and the insert are serialised for the whole table.
  PERFORM pg_advisory_xact_lock(hashtext('public.ingest_zk_shadow_node'));

  SELECT * INTO v_existing FROM public.zk_shadow_nodes WHERE node_hash = p_node_hash;
  IF FOUND THEN
    IF v_existing.device_id = p_device_id AND v_existing.seq_no = p_seq_no THEN
      RETURN jsonb_build_object('accepted', true, 'duplicate', true, 'node_hash', p_node_hash);
    END IF;
    RETURN jsonb_build_object('accepted', false, 'error', 'F35_EQUIVOCATION_SPLIT_BRAIN_DETECTED');
  END IF;

  SELECT last_seq INTO v_last_seq FROM public.zk_device_watermarks WHERE device_id = p_device_id FOR UPDATE;
  IF FOUND AND p_seq_no <= v_last_seq THEN
    IF EXISTS (SELECT 1 FROM public.zk_shadow_nodes WHERE device_id = p_device_id AND seq_no = p_seq_no) THEN
      RETURN jsonb_build_object('accepted', false, 'error', 'F35_EQUIVOCATION_SPLIT_BRAIN_DETECTED');
    END IF;
    RETURN jsonb_build_object('accepted', false, 'error', 'STALE_DEVICE_EPOCH_SEQ', 'last_seq', v_last_seq);
  END IF;

  -- Count the larger of the declared request size and the measured row size; a caller cannot under-declare.
  v_row_bytes := GREATEST(
    p_payload_bytes::bigint,
    pg_column_size(ROW(p_node_hash, p_device_id, p_seq_no, p_parent_hashes, p_epoch_merkle_root, p_events_rolled_up, p_timestamp_ns))::bigint
  );
  v_used_bytes := GREATEST(
    pg_database_size(current_database()),
    (SELECT COALESCE(SUM(payload_bytes), 0) FROM public.zk_shadow_nodes)
  );
  IF v_used_bytes + v_row_bytes > c_db_cap_bytes THEN
    RETURN jsonb_build_object(
      'accepted', false,
      'operating_mode', 'LOCAL_ONLY_SOVEREIGN_MODE',
      'reason', 'F55_DB_450_MIB_HARD_CAP',
      'db_bytes_used', v_used_bytes
    );
  END IF;

  INSERT INTO public.zk_shadow_nodes
    (node_hash, device_id, seq_no, parent_hashes, epoch_merkle_root, events_rolled_up, timestamp_ns, payload_bytes)
  VALUES
    (p_node_hash, p_device_id, p_seq_no, p_parent_hashes, p_epoch_merkle_root, p_events_rolled_up, p_timestamp_ns::numeric, v_row_bytes::integer);

  INSERT INTO public.zk_device_watermarks AS w (device_id, last_seq, updated_at)
  VALUES (p_device_id, p_seq_no, now())
  ON CONFLICT (device_id) DO UPDATE SET last_seq = EXCLUDED.last_seq, updated_at = EXCLUDED.updated_at;

  RETURN jsonb_build_object('accepted', true, 'duplicate', false, 'node_hash', p_node_hash, 'db_bytes_used', v_used_bytes + v_row_bytes);
END;
$$;

REVOKE ALL ON FUNCTION public.ingest_zk_shadow_node(text, text, bigint, text[], text, bigint, text, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ingest_zk_shadow_node(text, text, bigint, text[], text, bigint, text, integer) TO service_role;

COMMIT;
