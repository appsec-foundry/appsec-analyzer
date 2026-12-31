"""analyzers/ai_sdks.py — imports that show an application uses a language model, an agent framework or MCP.

One list for every scanner that asks whether a file belongs to an AI feature. An import is a lead:
it proves neither a model call nor a weakness.
"""

from __future__ import annotations

import re

_PY_MODELS = (
    r"openai|anthropic|langchain\w*|llama_index|llama_cpp|litellm|ollama|cohere|mistralai|groq|vertexai|vllm"
    r"|google\.generativeai|google\.genai|langchain_\w+"
)
_PY_AGENTS = (
    r"langgraph\w*|crewai\w*|autogen\w*|pydantic_ai|smolagents|semantic_kernel|google\.adk|strands|agno|dspy|haystack"
)
_JS_MODELS = (
    r"openai|@anthropic-ai/sdk|@google/generative-ai|@google/genai|langchain(?:/[\w/-]+)?|@langchain/[\w/-]+|ai"
    r"|@ai-sdk/[\w/-]+|ollama|cohere-ai|@mistralai/mistralai|groq-sdk|llamaindex|@aws-sdk/client-bedrock-runtime"
)
_JS_AGENTS = r"@openai/agents(?:-[\w-]+)?|@anthropic-ai/claude-agent-sdk|@mastra/[\w/-]+|genkit|@genkit-ai/[\w/-]+"
_JVM_GO_NET = (
    r"^[ \t]*import\s+(?:static\s+)?(?:dev\.langchain4j|org\.springframework\.ai|com\.openai|com\.anthropic)\."
    r"|^[ \t]*using\s+(?:Microsoft\.SemanticKernel|Microsoft\.Extensions\.AI|Azure\.AI\.OpenAI|OpenAI)\b"
    r"|['\"]github\.com/(?:openai/openai-go|sashabaranov/go-openai|anthropics/anthropic-sdk-go|tmc/langchaingo)\b"
)


def _python_import(names: str) -> str:
    return rf"^[ \t]*(?:import|from)\s+(?:{names})(?![\w])"


def _js_import(names: str) -> str:
    return rf"\b(?:from|require\s*\(|import\s*\(?)\s*['\"](?:{names})['\"]"


# A model SDK or an agent framework, or a direct call to a chat completion API.
MODEL_USE = (
    rf"{_python_import(f'{_PY_MODELS}|{_PY_AGENTS}')}|{_js_import(f'{_JS_MODELS}|{_JS_AGENTS}')}|{_JVM_GO_NET}"
    # OpenAI Agents SDK: its package has the generic name `agents`, so an imported name decides.
    r"|^[ \t]*from\s+agents\s+import\b[^\n]*\b(?:Agent|Runner|function_tool)\b"
    r"|\bchat\s*\.\s*completions\s*\.\s*create\s*\(|\bChatCompletion\s*\.\s*create\s*\(|\bgenerateContent\s*\("
)
# The Model Context Protocol: an SDK, or the protocol's own method name in a server without one.
MCP_USE = (
    rf"{_python_import('mcp|fastmcp')}|{_js_import(r'@modelcontextprotocol/[\w./-]+|fastmcp|mcp-framework')}"
    r"|^[ \t]*import\s+io\.modelcontextprotocol\."
    r"|^[ \t]*using\s+ModelContextProtocol\b"
    r"|['\"]github\.com/(?:modelcontextprotocol/go-sdk|mark3labs/mcp-go)\b"
    r"|['\"]tools/call['\"]"
)

# Vector databases and libraries that hold a knowledge base.
VECTOR_STORE = (
    rf"{_python_import('chromadb|pinecone|weaviate|qdrant_client|pymilvus|faiss|pgvector|lancedb')}"
    rf"|{_js_import(r'chromadb|@pinecone-database/pinecone|weaviate-client|weaviate-ts-client|@qdrant/js-client-rest|@zilliz/milvus2-sdk-node|pgvector(?:/[\w-]+)?|@lancedb/lancedb')}"
)

# The recon signal kind of MCP_USE. It shows tools offered or used, not a model call.
MCP_SIGNAL = "mcp-sdk"

MODEL_USE_RE = re.compile(MODEL_USE, re.MULTILINE)
MCP_USE_RE = re.compile(MCP_USE, re.MULTILINE)
VECTOR_STORE_RE = re.compile(VECTOR_STORE, re.MULTILINE)


def names_ai(text: str) -> bool:
    """Whether a file uses a language model, an agent framework or MCP."""
    return bool(MODEL_USE_RE.search(text) or MCP_USE_RE.search(text))
