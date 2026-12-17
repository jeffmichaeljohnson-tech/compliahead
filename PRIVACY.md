# CompliAhead Privacy Notice

**Status:** `Conformity: NOT CLAIMED`  
**Contact:** `compliance@compliahead.org`

## 1. Local-First Zero-Telemetry Architecture
CompliAhead processes source files, compliance scans, audit binders, and the WORM SQLite ledger locally on your machine. It contains no embedded advertising SDKs or hidden analytics telemetry.

## 2. Artificial Intelligence & Local Processing Disclosures
- **Automated Assistance:** CompliAhead includes local deterministic static analysis and optional AI assistant integrations (`openai`, `anthropic`, `gemini`, `cohere`, `openrouter`, `replicate`, `elevenlabs`, `deepgram`, `runway`, `vapi`, `retell`) strictly through user-configured workflows or explicit connector adapters. No external AI provider API calls run automatically from the core micro-kernel.
- **Data Processing & Retention:** Any personal data, vector/embedding metadata (`chromadb`, `milvus`, `pgvector`, `pinecone`, `qdrant`, `weaviate`), or audit artifacts remain under local workspace storage (`0o600`/`0o700`) unless explicitly configured by the operator to sync via BYOC or the end-to-end encrypted Zero-Knowledge relay.
- **Subject Rights & GDPR Erasure:** Subject-key erasure mechanisms (`subject_dek_vault` DEK overwriting) operate locally; human review governs regulatory compliance determinations.

## 3. Biometric, Liveness & Voice Verification
Optional multi-modal human verification features (WebAuthn platform authenticators, 3-frame screen-chroma optical liveness, AirPods IMU kinematics, and optional local voice/audio correlation) validate cryptographic assertions and derived digests locally without uploading raw biometric templates, camera video, or voice recordings.

## 4. Networked Optional Surfaces
Outbound requests execute only when explicitly invoked by the operator for RFC 3161 TSA timestamping, trademark docket queries, statutory delta feeds, or encrypted companion relay envelopes. In-memory OAuth clients, PKCE codes, Telegram `initData` replay digests, and blind-relay envelopes expire in memory and are discarded on shutdown.
