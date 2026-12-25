# `@ring0/agent-workers`

Strictly-typed Safe YOLO reference worker adapters connecting frontier agent harnesses onto [`ring0.run`](https://ring0.run) bare-metal Linux microVMs:

- **Claude Managed Agents (`ClaudeManagedAgentWorker`)**: Session-scoped microVM provisioning, host-side `ANTHROPIC_API_KEY` injection, live RAM+disk session forks, and automatic between-turn hibernation.
- **Cursor Self-Hosted Machines (`CursorMachineBridge`)**: Workspace provisioning from snapshots/templates, Wake-on-HTTP preview URLs and tokens, suspend/resume hibernation, and instant live cloning.
- **OpenAI Agents SDK (`OpenAIAgentsSandboxRunner`)**: Shell and 1080p virtual desktop computer-use tool execution with host-side `OPENAI_API_KEY` injection and LLM spend caps.
- **OpenCode (`OpenCodeWorkspaceAdapter`)**: Multi-provider BYOK (Anthropic, OpenAI, OpenRouter, Gemini) Vault injection, hot wake, SSH TUI handles, and live model-comparison forks.

To provision microVMs, set `RING0_API_KEY` from a subscribed Ring0 organization.

## Installation

```bash
npm install @ring0/agent-workers
```

## Quick Start

```ts
import { createClaudeManagedAgentWorker } from "@ring0/agent-workers";

const worker = createClaudeManagedAgentWorker({
  apiKey: process.env.RING0_API_KEY,
  size: "small",
  maxLlmSpendUsd: 5.0,
  hibernateBetweenTurns: true,
  allowDomains: ["github.com", "registry.npmjs.org"],
});

const result = await worker.runToolTurn("sess-42", {
  type: "bash",
  cmd: "npm test",
});

console.log(result.exitCode, result.output);
```

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```
