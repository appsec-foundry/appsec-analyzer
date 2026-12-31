---
reason: The AI checks applied only where the code imports a language model library Analyzer knew. In two public MCP training repositories they applied to no file, and the fixed rules reported none of the tool arguments there that reach code, a command or a file.
affected_ids: [REQ-060, REQ-004, REQ-040]
compatibility: Assessments and scores of repositories with AI parts can change. The test case catalog has version 9 with the additional signals mcp_usage and vector_store, and the scanner rules INJ-TOOL-001 and INJ-TOOL-002 are added. Repositories without AI parts keep their results, except that a vector store alone now starts the question about retrieval.
verification: Cover each detected library and name that only looks like one, an MCP server without a model call, each kind of dangerous call with and without an effective check, and the language model guidance staying away from a plain MCP server. Run the scanner without a model on public MCP servers and vulnerable training repositories. Run make check-specs and the offline Analyzer gate. A run with a model needs its own approval.
---

# Examine AI features and agents

On 2026-12-31 the user asked whether Analyzer can find AI weaknesses better, and made clear that this means AI in general and not only MCP. The user then approved the text of REQ-060 and this order: first detect all AI parts and add fixed rules for tool arguments, then measure, and only then add questions for what no question covers yet: approval by a person, limits on cost and loops, identity of and communication between agents, poisoned knowledge bases and memory, and the origin of models and plugins. Until then the requirement is met in part.

The user was told these risks. More places to check mean more model calls and more source sent to the model, but only for applications with AI parts and within the budget. Fixed rules can report calls that are safe, so a hit becomes a finding only after the usual evidence review.

Without a model, the fixed rules reported 7 calls in the training repository damn-vulnerable-mcp-server, 7 in vulnerable-mcp-servers-lab and 5 in insecure-ai-app, where they reported none before. In the public repository of reference MCP servers they reported two calls in the Git server, whose repository path is a tool argument. In 7,426 further Python and JavaScript files without vulnerable tools they reported none. How many more findings an assessment gives shows only in a run with a model.

Not covered: a tool that calls a dangerous function in another file, and tools in languages other than Python, JavaScript and TypeScript. The model review remains responsible for them. The OWASP list for language models was renumbered in 2026; adopting the new numbers is a separate change.
