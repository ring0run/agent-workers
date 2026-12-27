import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  createClaudeManagedAgentWorker,
  createCursorMachineBridge,
  createOpenAIAgentsSandboxRunner,
  createOpenCodeWorkspaceAdapter,
} from "../src/index.js";

const VALID_KEY = "ring0_workers_test_key";

interface MockRequest {
  method: string;
  url: string;
  body: Record<string, any>;
}

interface MockApi {
  server: http.Server;
  baseUrl: string;
  requests: MockRequest[];
  sandboxes: Map<string, Record<string, any>>;
  createDelayMs: number;
  commandDelayMsByPattern: Map<string, number>;
  failHibernateIds: Set<string>;
  failCommandPattern: string | null;
}

function startMockApi(): Promise<MockApi> {
  const sandboxes = new Map<string, Record<string, any>>();
  const files = new Map<string, string>();
  const requests: MockRequest[] = [];
  const commandDelayMsByPattern = new Map<string, number>();
  const failHibernateIds = new Set<string>();
  let seq = 1;
  const apiState: { createDelayMs: number; failCommandPattern: string | null } = {
    createDelayMs: 0,
    failCommandPattern: null,
  };

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw ? (JSON.parse(raw) as Record<string, any>) : {};
      const method = req.method ?? "GET";
      const reqUrl = req.url ?? "/";
      requests.push({ method, url: reqUrl, body });

      const send = (status: number, data?: unknown) => {
        if (status === 204) {
          res.writeHead(204);
          res.end();
          return;
        }
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(data));
      };

      if (req.headers.authorization !== `Bearer ${VALID_KEY}`) {
        send(401, { error: "unauthorized", message: "missing token" });
        return;
      }

      const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (method === "POST" && pathname === "/api/v1/sandboxes") {
        const respondCreate = () => {
          const id = `sbx-worker-${seq++}`;
          const sbx = {
            id,
            name: body.name ?? id,
            size: body.size ?? "small",
            region: body.region ?? "us-east",
            state: "running",
            nested_kvm: false,
            generation: 1,
            node_id: "node-us-east-1",
            guest_ip: "198.51.100.55",
            ssh_command: `ring0 ssh ${id}`,
            preview_base_url: `https://${id}-8080.on.ring0.run`,
            idle_hibernate_secs: body.idle_hibernate_secs ?? 300,
            hard_ttl_secs: body.hard_ttl_secs ?? 86400,
            last_state_change_unix: 1700000000,
            created_at: "2026-01-01T00:00:00Z",
            network_policy: body.network_policy ?? null,
          };
          sandboxes.set(id, sbx);
          send(201, sbx);
        };
        if (apiState.createDelayMs > 0) {
          setTimeout(respondCreate, apiState.createDelayMs);
        } else {
          respondCreate();
        }
        return;
      }

      if (method === "GET" && pathname === "/api/v1/sandboxes") {
        const nameFilter = parsedUrl.searchParams.get("name");
        const list = Array.from(sandboxes.values()).filter(
          (s) => !nameFilter || String(s.name).includes(nameFilter),
        );
        send(200, list);
        return;
      }

      const match = pathname.match(/^\/api\/v1\/sandboxes\/([^/]+)(?:\/(.*))?$/);
      if (match) {
        const [, id, rest = ""] = match;
        const sbx = sandboxes.get(id);
        if (!sbx) {
          send(404, { error: "not_found", message: id });
          return;
        }

        if (method === "GET" && rest === "") {
          send(200, sbx);
          return;
        }
        if (method === "DELETE" && rest === "") {
          sandboxes.delete(id);
          send(204);
          return;
        }
        if (method === "POST" && rest === "commands") {
          const runExec = () => {
            if (sbx.state !== "running") {
              send(409, {
                error: "sandbox_hibernated",
                message: `sandbox '${id}' is not running (state: SANDBOX_STATE_${String(sbx.state).toUpperCase()})`,
              });
              return;
            }
            if (apiState.failCommandPattern && String(body.cmd ?? "").includes(apiState.failCommandPattern)) {
              send(200, {
                exit_code: 128,
                stdout: "",
                stderr: "fatal: repository not found\n",
                duration_ms: 10,
                truncated: false,
                timed_out: false,
              });
              return;
            }
            send(200, {
              exit_code: 0,
              stdout: `exec:${body.cmd}\n`,
              stderr: "",
              duration_ms: 10,
              truncated: false,
              timed_out: false,
            });
          };
          const cmdStr = String(body.cmd ?? "");
          let delayMs = 0;
          for (const [pattern, ms] of commandDelayMsByPattern.entries()) {
            if (cmdStr.includes(pattern)) {
              delayMs = ms;
              break;
            }
          }
          if (delayMs > 0) {
            setTimeout(runExec, delayMs);
          } else {
            runExec();
          }
          return;
        }
        if (method === "PUT" && rest === "files") {
          if (sbx.state !== "running") {
            send(409, {
              error: "sandbox_hibernated",
              message: `sandbox '${id}' is not running (state: SANDBOX_STATE_${String(sbx.state).toUpperCase()})`,
            });
            return;
          }
          const content = String(body.content ?? "");
          files.set(`${id}:${body.path}`, content);
          send(200, { path: body.path, bytes_written: Buffer.byteLength(content, "utf8") });
          return;
        }
        if (method === "GET" && rest === "files") {
          if (sbx.state !== "running") {
            send(409, {
              error: "sandbox_hibernated",
              message: `sandbox '${id}' is not running (state: SANDBOX_STATE_${String(sbx.state).toUpperCase()})`,
            });
            return;
          }
          const p = parsedUrl.searchParams.get("path") ?? "";
          const content = files.get(`${id}:${p}`) ?? "";
          send(200, {
            path: p,
            mode: 420,
            size_bytes: Buffer.byteLength(content, "utf8"),
            content_base64: Buffer.from(content, "utf8").toString("base64"),
            content_utf8: content,
          });
          return;
        }
        if (method === "POST" && rest === "preview-token") {
          send(200, {
            sandbox_id: id,
            port: body.port ?? 3000,
            token: "tok-preview-123",
            url: `https://${id}-${body.port ?? 3000}.on.ring0.run/?r0_token=tok-preview-123`,
            expires_at_unix: 1700003600,
          });
          return;
        }
        if (method === "POST" && rest === "desktop") {
          if (sbx.state !== "running") {
            send(409, {
              error: "sandbox_hibernated",
              message: `sandbox '${id}' is not running (state: SANDBOX_STATE_${String(sbx.state).toUpperCase()})`,
            });
            return;
          }
          send(200, {
            sandbox_id: id,
            running: true,
            width: body.width ?? 1280,
            height: body.height ?? 720,
            fps: body.fps ?? 30,
            viewer_url: `https://${id}-6080.on.ring0.run`,
          });
          return;
        }
        if (method === "POST" && rest === "desktop/screenshot") {
          if (sbx.state !== "running") {
            send(409, {
              error: "sandbox_hibernated",
              message: `sandbox '${id}' is not running (state: SANDBOX_STATE_${String(sbx.state).toUpperCase()})`,
            });
            return;
          }
          send(200, {
            format: body.format ?? "png",
            duration_ms: 12,
            bytes: 8,
            image_base64: Buffer.from("fake-png").toString("base64"),
          });
          return;
        }
        if (method === "POST" && rest === "desktop/input") {
          if (sbx.state !== "running") {
            send(409, {
              error: "sandbox_hibernated",
              message: `sandbox '${id}' is not running (state: SANDBOX_STATE_${String(sbx.state).toUpperCase()})`,
            });
            return;
          }
          send(200, { duration_ms: 5 });
          return;
        }
        if (method === "POST" && rest === "fork") {
          const forkId = `sbx-fork-${seq++}`;
          const forked = {
            ...sbx,
            id: forkId,
            name: body.name ?? forkId,
            ssh_command: `ring0 ssh ${forkId}`,
            preview_base_url: `https://${forkId}-8080.on.ring0.run`,
          };
          sandboxes.set(forkId, forked);
          send(201, forked);
          return;
        }
        if (method === "POST" && rest === "hibernate") {
          if (failHibernateIds.has(id)) {
            send(409, { error: "sleeping_storage_quota", message: "hibernation storage quota exceeded" });
            return;
          }
          sbx.state = "hibernated";
          send(200, {
            sandbox: sbx,
            snapshot_id: `snap-hib-${id}`,
            snapshot_ms: 410,
            local_nvme_mib: 190,
            r2_zstd_mib: 0,
          });
          return;
        }
        if (method === "POST" && rest === "wake") {
          sbx.state = "running";
          sbx.generation = Number(sbx.generation) + 1;
          send(200, { sandbox: sbx, wake_ms: 350, generation: sbx.generation });
          return;
        }
      }

      send(404, { error: "not_found", message: `${method} ${pathname}` });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        requests,
        sandboxes,
        get createDelayMs() {
          return apiState.createDelayMs;
        },
        set createDelayMs(v: number) {
          apiState.createDelayMs = v;
        },
        commandDelayMsByPattern,
        failHibernateIds,
        get failCommandPattern() {
          return apiState.failCommandPattern;
        },
        set failCommandPattern(v: string | null) {
          apiState.failCommandPattern = v;
        },
      });
    });
  });
}

describe("@ring0/agent-workers", () => {
  let api: MockApi;

  before(async () => {
    api = await startMockApi();
  });

  after(async () => {
    await new Promise<void>((resolve) => api.server.close(() => resolve()));
  });

  it("ClaudeManagedAgentWorker injects Anthropic key via Vault and hibernates between turns", async () => {
    const worker = createClaudeManagedAgentWorker({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
      maxLlmSpendUsd: 4,
      hibernateBetweenTurns: true,
    });

    const turn1 = await worker.runToolTurn("sess-1", { type: "bash", cmd: "echo turn1" });
    assert.equal(turn1.ok, true);
    assert.equal(turn1.output, "exec:echo turn1\n");
    assert.equal(turn1.hibernatedAfterTurn, true);

    const createReq = api.requests.find(
      (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "claude-managed-sess-1",
    );
    assert.ok(createReq);
    assert.equal(createReq.body.env_vars.ANTHROPIC_API_KEY, "ring0_ph_anthropic_api_key");
    assert.equal(createReq.body.network_policy.credentials[0].secret_ref, "secret:ANTHROPIC_API_KEY");
    assert.equal(createReq.body.network_policy.credentials[0].header_name, "x-api-key");

    // Second turn auto-wakes hibernated session
    const turn2 = await worker.runToolTurn("sess-1", {
      type: "write_file",
      path: "/workspace/notes.txt",
      content: "saved",
    });
    assert.equal(turn2.ok, true);
    assert.match(turn2.output, /wrote 5 bytes/);

    const forked = await worker.forkSession("sess-1", "sess-1b");
    assert.match(forked.id, /^sbx-fork-/);

    await worker.terminateSession("sess-1");
    await worker.terminateSession("sess-1b");
  });

  it("CursorMachineBridge provisions, syncs files, mints preview tokens, suspends, and clones", async () => {
    const bridge = createCursorMachineBridge({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
      size: "default",
    });

    const handle = await bridge.provisionMachine({
      machineId: "dev-42",
      repoUrl: "https://github.com/acme/web.git",
      branch: "main",
    });
    assert.equal(handle.machineId, "dev-42");

    await bridge.syncFile("dev-42", "/workspace/app.ts", "export const ok = true;");
    const read = await bridge.readFile("dev-42", "/workspace/app.ts");
    assert.equal(read.content_utf8, "export const ok = true;");

    const token = await bridge.mintPreviewToken("dev-42", 3000);
    assert.equal(token.port, 3000);
    assert.match(token.url, /r0_token=tok-preview-123/);

    const suspended = await bridge.suspendMachine("dev-42");
    assert.equal(suspended.sandbox.state, "hibernated");

    const clone = await bridge.cloneMachine("dev-42", "dev-42-fork");
    assert.match(clone.sandboxId, /^sbx-fork-/);

    await bridge.destroyMachine("dev-42");
    await bridge.destroyMachine("dev-42-fork");
  });

  it("OpenAIAgentsSandboxRunner runs shell and virtual desktop computer actions safely", async () => {
    const runner = createOpenAIAgentsSandboxRunner({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
      maxLlmSpendUsd: 3,
      enableComputerTool: true,
    });

    const shellRes = await runner.runShell("pytest -q");
    assert.equal(shellRes.exit_code, 0);

    const shot = await runner.runComputerAction({ type: "screenshot" });
    assert.equal(shot.ok, true);
    assert.equal(shot.screenshot?.format, "png");
    assert.equal(shot.screenshot?.bytes, 8);

    const click = await runner.runComputerAction({ type: "click", x: 100, y: 200 });
    assert.equal(click.ok, true);

    const hib = await runner.hibernate();
    assert.equal(hib?.sandbox.state, "hibernated");

    await runner.destroy();
  });

  it("OpenCodeWorkspaceAdapter wires all 4 providers via Vault and forks for model comparison", async () => {
    const adapter = createOpenCodeWorkspaceAdapter({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
    });

    const sbx = await adapter.openWorkspace("opencode-demo");
    assert.match(sbx.ssh_command, /^ring0 ssh /);

    const createReq = api.requests.find(
      (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "opencode-demo",
    );
    assert.ok(createReq);
    assert.equal(createReq.body.network_policy.credentials.length, 4);
    assert.equal(createReq.body.env_vars.GOOGLE_GENERATIVE_AI_API_KEY, "ring0_ph_gem");

    const taskRes = await adapter.runTask("Add tests", { model: "anthropic/claude-sonnet-4-5" });
    assert.equal(taskRes.exit_code, 0);
    assert.match(taskRes.stdout, /opencode run --model 'anthropic\/claude-sonnet-4-5' 'Add tests'/);

    const forks = await adapter.forkForModelComparison(["opencode-claude", "opencode-gpt"]);
    assert.equal(forks.length, 2);

    await adapter.destroy();
  });

  it("coalesces concurrent sandbox creation and ref-counts active turns before hibernating", async () => {
    api.createDelayMs = 40;
    try {
      // 1. Concurrent ClaudeManagedAgentWorker.getOrCreateSession creates only ONE sandbox
      const worker = createClaudeManagedAgentWorker({
        apiUrl: api.baseUrl,
        apiKey: VALID_KEY,
        hibernateBetweenTurns: true,
      });
      const createsBeforeClaude = api.requests.filter(
        (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "claude-managed-race-1",
      ).length;
      const [s1, s2, s3] = await Promise.all([
        worker.getOrCreateSession("race-1"),
        worker.getOrCreateSession("race-1"),
        worker.getOrCreateSession("race-1"),
      ]);
      assert.equal(s1.id, s2.id);
      assert.equal(s2.id, s3.id);
      const createsAfterClaude = api.requests.filter(
        (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "claude-managed-race-1",
      ).length;
      assert.equal(createsAfterClaude - createsBeforeClaude, 1);

      // 2. Parallel runToolTurn calls wait until the last active turn finishes before hibernating
      api.commandDelayMsByPattern.set("SLOW_CMD", 80);
      const [fastTurn, slowTurn] = await Promise.all([
        worker.runToolTurn("race-1", { type: "bash", cmd: "echo FAST_CMD" }),
        worker.runToolTurn("race-1", { type: "bash", cmd: "echo SLOW_CMD" }),
      ]);
      assert.equal(fastTurn.ok, true);
      assert.equal(slowTurn.ok, true);
      assert.equal(fastTurn.hibernatedAfterTurn, false, "first completing turn must not hibernate while peer turn runs");
      assert.equal(slowTurn.hibernatedAfterTurn, true, "last completing turn must hibernate cleanly");
      assert.equal(api.sandboxes.get(s1.id)?.state, "hibernated");
      await worker.terminateSession("race-1");

      // 3. Concurrent OpenAIAgentsSandboxRunner.start creates only ONE sandbox
      const openaiRunner = createOpenAIAgentsSandboxRunner({
        apiUrl: api.baseUrl,
        apiKey: VALID_KEY,
      });
      const [o1, o2] = await Promise.all([
        openaiRunner.start("openai-race"),
        openaiRunner.start("openai-race"),
      ]);
      assert.equal(o1.id, o2.id);
      const openaiCreates = api.requests.filter(
        (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "openai-race",
      ).length;
      assert.equal(openaiCreates, 1);
      await openaiRunner.destroy();

      // 4. Concurrent OpenCodeWorkspaceAdapter.openWorkspace creates only ONE sandbox
      const opencode = createOpenCodeWorkspaceAdapter({
        apiUrl: api.baseUrl,
        apiKey: VALID_KEY,
      });
      const [oc1, oc2] = await Promise.all([
        opencode.openWorkspace("opencode-race"),
        opencode.openWorkspace("opencode-race"),
      ]);
      assert.equal(oc1.id, oc2.id);
      const opencodeCreates = api.requests.filter(
        (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "opencode-race",
      ).length;
      assert.equal(opencodeCreates, 1);
      await opencode.destroy();

      // 5. Concurrent CursorMachineBridge.provisionMachine coalesces by machineId
      const bridge = createCursorMachineBridge({
        apiUrl: api.baseUrl,
        apiKey: VALID_KEY,
      });
      const [c1, c2] = await Promise.all([
        bridge.provisionMachine({ machineId: "race-m1" }),
        bridge.provisionMachine({ machineId: "race-m1" }),
      ]);
      assert.equal(c1.sandboxId, c2.sandboxId);
      const cursorCreates = api.requests.filter(
        (r) => r.method === "POST" && r.url === "/api/v1/sandboxes" && r.body.name === "cursor-machine-race-m1",
      ).length;
      assert.equal(cursorCreates, 1);
      await bridge.destroyMachine("race-m1");
    } finally {
      api.createDelayMs = 0;
      api.commandDelayMsByPattern.clear();
    }
  });

  it("recovers transparently from server-side idle hibernation across all four adapters", async () => {
    // 1. ClaudeManagedAgentWorker with hibernateBetweenTurns: false
    const claude = createClaudeManagedAgentWorker({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
      hibernateBetweenTurns: false,
    });
    const claudeTurn1 = await claude.runToolTurn("idle-claude", { type: "bash", cmd: "echo 1" });
    api.sandboxes.get(claudeTurn1.sandboxId)!.state = "hibernated";
    const claudeTurn2 = await claude.runToolTurn("idle-claude", { type: "bash", cmd: "echo 2" });
    assert.equal(claudeTurn2.ok, true);
    assert.equal(api.sandboxes.get(claudeTurn1.sandboxId)!.state, "running");
    await claude.terminateSession("idle-claude");

    // 2. CursorMachineBridge
    const cursor = createCursorMachineBridge({ apiUrl: api.baseUrl, apiKey: VALID_KEY });
    const handle = await cursor.provisionMachine({ machineId: "idle-cursor" });
    api.sandboxes.get(handle.sandboxId)!.state = "hibernated";
    const cursorExec = await cursor.execTask("idle-cursor", "echo woke");
    assert.equal(cursorExec.exit_code, 0);
    api.sandboxes.get(handle.sandboxId)!.state = "hibernated";
    await cursor.syncFile("idle-cursor", "/workspace/f.txt", "data");
    api.sandboxes.get(handle.sandboxId)!.state = "hibernated";
    const cursorRead = await cursor.readFile("idle-cursor", "/workspace/f.txt");
    assert.equal(cursorRead.content_utf8, "data");
    await cursor.destroyMachine("idle-cursor");

    // 3. OpenAIAgentsSandboxRunner
    const openai = createOpenAIAgentsSandboxRunner({ apiUrl: api.baseUrl, apiKey: VALID_KEY });
    await openai.runShell("echo init");
    api.sandboxes.get(openai.sandboxId!)!.state = "hibernated";
    const oShell = await openai.runShell("echo after-idle");
    assert.equal(oShell.exit_code, 0);
    api.sandboxes.get(openai.sandboxId!)!.state = "hibernated";
    const oShot = await openai.runComputerAction({ type: "screenshot" });
    assert.equal(oShot.ok, true);
    await openai.destroy();

    // 4. OpenCodeWorkspaceAdapter
    const opencode = createOpenCodeWorkspaceAdapter({ apiUrl: api.baseUrl, apiKey: VALID_KEY });
    await opencode.openWorkspace("idle-opencode");
    api.sandboxes.get(opencode.sandboxId!)!.state = "hibernated";
    const ocRes = await opencode.runTask("Fix lint");
    assert.equal(ocRes.exit_code, 0);
    await opencode.destroy();
  });

  it("terminateSession and destroyMachine find and destroy sandboxes via API when process-local cache is empty", async () => {
    // 1. ClaudeManagedAgentWorker across simulated controller restart
    const workerA = createClaudeManagedAgentWorker({ apiUrl: api.baseUrl, apiKey: VALID_KEY });
    const sbxTarget = await workerA.getOrCreateSession("restart-1");
    const sbxSibling = await workerA.getOrCreateSession("restart-1b");
    assert.equal(api.sandboxes.has(sbxTarget.id), true);
    assert.equal(api.sandboxes.has(sbxSibling.id), true);

    const workerAfterRestart = createClaudeManagedAgentWorker({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
    });
    const termRes = await workerAfterRestart.terminateSession("restart-1");
    assert.equal(termRes.found, true);
    assert.equal(termRes.destroyed, true);
    assert.equal(termRes.sandboxId, sbxTarget.id);
    assert.equal(api.sandboxes.has(sbxTarget.id), false, "target sandbox must be destroyed on cache miss");
    assert.equal(api.sandboxes.has(sbxSibling.id), true, "prefix-similar sibling sandbox must not be touched");

    // Second terminate on missing session returns explicit not-found
    const missingTerm = await workerAfterRestart.terminateSession("restart-1");
    assert.equal(missingTerm.found, false);
    assert.equal(missingTerm.destroyed, false);
    await workerAfterRestart.terminateSession("restart-1b");

    // 2. CursorMachineBridge across simulated process restart
    const bridgeA = createCursorMachineBridge({ apiUrl: api.baseUrl, apiKey: VALID_KEY });
    const mTarget = await bridgeA.provisionMachine({ machineId: "restart-dev" });
    const mSibling = await bridgeA.provisionMachine({ machineId: "restart-dev-2" });

    const bridgeAfterRestart = createCursorMachineBridge({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
    });
    const destroyRes = await bridgeAfterRestart.destroyMachine("restart-dev");
    assert.equal(destroyRes.found, true);
    assert.equal(destroyRes.destroyed, true);
    assert.equal(destroyRes.sandboxId, mTarget.sandboxId);
    assert.equal(api.sandboxes.has(mTarget.sandboxId), false);
    assert.equal(api.sandboxes.has(mSibling.sandboxId), true);

    const missingDestroy = await bridgeAfterRestart.destroyMachine("restart-dev");
    assert.equal(missingDestroy.found, false);
    assert.equal(missingDestroy.destroyed, false);
    await bridgeAfterRestart.destroyMachine("restart-dev-2");
  });

  it("runToolTurn preserves tool result and original error when post-turn hibernate fails", async () => {
    const worker = createClaudeManagedAgentWorker({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
      hibernateBetweenTurns: true,
    });
    const sbx = await worker.getOrCreateSession("hib-fail-sess");
    api.failHibernateIds.add(sbx.id);
    try {
      const turn = await worker.runToolTurn("hib-fail-sess", { type: "bash", cmd: "echo deployed" });
      assert.equal(turn.ok, true);
      assert.equal(turn.output, "exec:echo deployed\n");
      assert.equal(turn.hibernatedAfterTurn, false);
      assert.match(turn.hibernateError ?? "", /storage quota/i);

      // Tool error is not masked by hibernate error either
      const badCallWorker = createClaudeManagedAgentWorker({
        apiUrl: api.baseUrl,
        apiKey: VALID_KEY,
        hibernateBetweenTurns: true,
      });
      const sbx2 = await badCallWorker.getOrCreateSession("hib-mask-sess");
      api.failHibernateIds.add(sbx2.id);
      const origExec = badCallWorker.client.exec.bind(badCallWorker.client);
      (badCallWorker.client as any).exec = async () => {
        throw new Error("primary tool error");
      };
      await assert.rejects(
        () => badCallWorker.runToolTurn("hib-mask-sess", { type: "bash", cmd: "echo boom" }),
        /primary tool error/,
      );
      (badCallWorker.client as any).exec = origExec;
      await badCallWorker.terminateSession("hib-mask-sess");
    } finally {
      api.failHibernateIds.delete(sbx.id);
      await worker.terminateSession("hib-fail-sess");
    }
  });

  it("CursorMachineBridge reuses existing machine, cleans up sandbox on failed clone, and removes duplicate name matches", async () => {
    const bridge = createCursorMachineBridge({ apiUrl: api.baseUrl, apiKey: VALID_KEY });

    // 1. Failed git clone destroys the newly created sandbox and does not orphan it
    api.failCommandPattern = "bad-repo.git";
    const beforeCount = api.sandboxes.size;
    await assert.rejects(
      () => bridge.provisionMachine({ machineId: "clone-fail-1", repoUrl: "https://github.com/acme/bad-repo.git" }),
      /Failed cloning/,
    );
    assert.equal(api.sandboxes.size, beforeCount, "failed clone must not leak a sandbox");
    api.failCommandPattern = null;

    // 2. Repeated provisionMachine calls reuse the same sandbox (no duplicate VM)
    const h1 = await bridge.provisionMachine({ machineId: "reuse-m1" });
    const h2 = await bridge.provisionMachine({ machineId: "reuse-m1" });
    assert.equal(h1.sandboxId, h2.sandboxId);

    // 3. New bridge instance after process restart also reuses the exact-name sandbox
    const bridge2 = createCursorMachineBridge({ apiUrl: api.baseUrl, apiKey: VALID_KEY });
    const h3 = await bridge2.provisionMachine({ machineId: "reuse-m1" });
    assert.equal(h3.sandboxId, h1.sandboxId);

    // 4. destroyMachine removes both cached sandbox and any extra exact-name orphan
    const orphan = await bridge2.client.createSandbox({ name: "cursor-machine-reuse-m1" });
    assert.equal(api.sandboxes.has(orphan.id), true);
    await bridge2.destroyMachine("reuse-m1");
    assert.equal(api.sandboxes.has(h1.sandboxId), false);
    assert.equal(api.sandboxes.has(orphan.id), false);
  });

  it("evicts stale cached sandboxes on 404 or terminal state and allows OpenAI/OpenCode destroy() to recover from 404", async () => {
    // 1. ClaudeManagedAgentWorker replaces an externally deleted or stopped sandbox
    const claude = createClaudeManagedAgentWorker({
      apiUrl: api.baseUrl,
      apiKey: VALID_KEY,
      idleHibernateSecs: 1,
      hibernateBetweenTurns: false,
    });
    const firstSbx = await claude.getOrCreateSession("stale-claude");
    api.sandboxes.delete(firstSbx.id);
    // Simulate stale cache past idle window
    (claude as any).lastActivityMs.set("stale-claude", Date.now() - 10_000);
    const replacement = await claude.getOrCreateSession("stale-claude");
    assert.notEqual(replacement.id, firstSbx.id);
    assert.equal(replacement.state, "running");

    // Terminal state is also evicted and replaced
    api.sandboxes.get(replacement.id)!.state = "stopped";
    (claude as any).lastActivityMs.set("stale-claude", Date.now() - 10_000);
    const replacement2 = await claude.getOrCreateSession("stale-claude");
    assert.notEqual(replacement2.id, replacement.id);
    await claude.terminateSession("stale-claude");

    // 2. CursorMachineBridge evicts dead cache entry on 404 / terminal state so provisionMachine works again
    const cursor = createCursorMachineBridge({ apiUrl: api.baseUrl, apiKey: VALID_KEY, idleHibernateSecs: 1 });
    const ch1 = await cursor.provisionMachine({ machineId: "stale-cursor" });
    api.sandboxes.delete(ch1.sandboxId);
    (cursor as any).lastActivityMs.set("stale-cursor", Date.now() - 10_000);
    await assert.rejects(() => cursor.execTask("stale-cursor", "echo hi"), /no longer exists/);
    const ch2 = await cursor.provisionMachine({ machineId: "stale-cursor" });
    assert.notEqual(ch2.sandboxId, ch1.sandboxId);
    await cursor.destroyMachine("stale-cursor");

    // 3. OpenAIAgentsSandboxRunner: destroy() handles 404 and clears state including desktopStarted
    const openai = createOpenAIAgentsSandboxRunner({ apiUrl: api.baseUrl, apiKey: VALID_KEY, idleHibernateSecs: 1 });
    await openai.runComputerAction({ type: "screenshot" });
    const oId1 = openai.sandboxId!;
    api.sandboxes.delete(oId1);
    await openai.destroy();
    assert.equal(openai.sandboxId, undefined);
    assert.equal((openai as any).desktopStarted, false);
    const oSbx2 = await openai.start("openai-recreated");
    assert.notEqual(oSbx2.id, oId1);
    // Stopped state on stale refresh recreates automatically
    api.sandboxes.get(oSbx2.id)!.state = "stopped";
    (openai as any).lastActivityMs = Date.now() - 10_000;
    const oSbx3 = await openai.start("openai-recreated");
    assert.notEqual(oSbx3.id, oSbx2.id);
    await openai.destroy();

    // 4. OpenCodeWorkspaceAdapter: destroy() handles 404 and clears state; stale terminal state recreates
    const opencode = createOpenCodeWorkspaceAdapter({ apiUrl: api.baseUrl, apiKey: VALID_KEY, idleHibernateSecs: 1 });
    const oc1 = await opencode.openWorkspace("oc-stale");
    api.sandboxes.delete(oc1.id);
    await opencode.destroy();
    assert.equal(opencode.sandboxId, undefined);
    const oc2 = await opencode.openWorkspace("oc-stale");
    assert.notEqual(oc2.id, oc1.id);
    api.sandboxes.get(oc2.id)!.state = "error";
    (opencode as any).lastActivityMs = Date.now() - 10_000;
    const oc3 = await opencode.openWorkspace("oc-stale");
    assert.notEqual(oc3.id, oc2.id);
    await opencode.destroy();
  });
});
