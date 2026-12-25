# AGENTS.md

Reference Safe YOLO worker adapters (`@ring0/agent-workers`) wiring Claude Managed Agents, Cursor Self-Hosted Machines, OpenAI Agents SDK, and OpenCode onto `ring0.run` bare-metal Linux microVMs.

## Canonical Reference
- Concise index: https://ring0.run/llms.txt
- Full platform reference: https://ring0.run/llms-full.txt
- Human and interactive docs: https://ring0.run/docs

## Environment
- Required: `RING0_API_KEY`

## Local Verification
```bash
npm run typecheck && npm run build && npm test
```

## Conventions
- Keep source and tests in strict TypeScript with zero third-party runtime dependencies beyond `@ring0/sdk`.
- Keep all provider keys strictly in the encrypted org vault (`secret:<NAME>`) and inject placeholders into guest env.
- Never use em dashes in copy, comments, docs, or tests.
