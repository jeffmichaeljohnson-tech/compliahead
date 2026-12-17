"""
CompliAhead repository reconnaissance signature tables: scan exclusions, source and media extensions,
manifests, deployment configs, AI SDK and vector database signatures, and personal data patterns.
"""

from __future__ import annotations

IGNORED_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".nomos42_data",
        ".compliahead_data",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".next",
        "dist",
        "build",
        "target",
        ".pytest_cache",
        ".mypy_cache",
        ".agents",
        ".claude",
        ".claude-plugin",
    }
)

SOURCE_CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".rs",
        ".go",
        ".java",
        ".kt",
        ".swift",
        ".rb",
        ".php",
        ".c",
        ".cpp",
        ".cs",
        ".sql",
        ".svelte",
        ".vue",
        ".astro",
        ".html",
        ".css",
        ".sh",
    }
)

SYNTHETIC_MEDIA_EXTENSIONS: tuple[str, ...] = (
    ".mp4",
    ".mov",
    ".png",
    ".webp",
    ".wav",
    ".mp3",
)

MANIFEST_FILENAMES: tuple[str, ...] = (
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "Cargo.toml",
    "go.mod",
)

DEPLOYMENT_CONFIG_PATHS: tuple[str, ...] = (
    "vercel.json",
    "netlify.toml",
    "wrangler.toml",
    "supabase/config.toml",
)

AI_SDK_SIGNATURES: dict[str, tuple[str, ...]] = {
    "openai": (r"\bopenai\b", r"@ai-sdk/openai"),
    "anthropic": (r"\banthropic\b", r"@anthropic-ai/sdk"),
    "google-genai": (
        r"google-genai",
        r"@google/genai",
        r"google\.genai",
        r"google-generativeai",
        r"@google/generative-ai",
    ),
    "langchain": (r"\blangchain\b", r"@langchain/", r"\blanggraph\b"),
    "vapi": (r"\bvapi\b", r"@vapi-ai/"),
    "elevenlabs": (r"\belevenlabs\b", r"@elevenlabs/"),
    "replicate": (r"\breplicate\b",),
    "transformers": (r"\btransformers\b", r"@xenova/transformers", r"@huggingface/transformers"),
}

VECTOR_DB_SIGNATURES: dict[str, tuple[str, ...]] = {
    "pgvector": (r"\bpgvector\b", r"create\s+extension\s+(?:if\s+not\s+exists\s+)?vector\b"),
    "milvus": (r"\bmilvus\b", r"\bpymilvus\b", r"@zilliz/milvus"),
    "pinecone": (r"\bpinecone\b", r"@pinecone-database/"),
    "qdrant": (r"\bqdrant\b", r"qdrant-client", r"@qdrant/"),
    "chromadb": (r"\bchromadb\b", r"\bchroma-core\b"),
}

PERSONAL_DATA_PATTERNS: dict[str, str] = {
    "auth_identity": r"\b(?:supabase\.auth|next-auth|clerk|user_email|customer_email|auth_user)\b",
    "regulated_records": r"\b(?:personal_data|patient_record|medical_chart|taxpayer_id|applicant_resume)\b",
}
