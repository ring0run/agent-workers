/**
 * @ring0/agent-workers: Safe YOLO worker adapters for Claude Managed Agents,
 * Cursor Self-Hosted Machines, OpenAI Agents SDK, and OpenCode backed by ring0.run
 * bare-metal microVMs.
 */

import {
  Ring0Client,
  Ring0Error,
  type ApprovalRule,
  type BudgetRule,
  type CredentialRule,
  type DesktopInputAction,
  type DesktopScreenshotResponse,
  type DesktopStartRequest,
  type ExecResponse,
  type ForkMode,
  type HibernateResponse,
  type NetworkPolicy,
  type PreviewTokenResponse,
  type ReadFileResponse,
  type Sandbox,
  type SandboxSize,
  type ScreenshotFormat,
  type VolumeMountSpec,
  type WakeResponse,
  type WriteFileResponse,
} from "@ring0/sdk";

export interface DestroySandboxResult {
  destroyed: boolean;
  found: boolean;
  sandboxId?: string;
}

export interface VaultSecretRuleSpec {
  /** Org Vault secret name (resolved host-side as `secret:<name>`). */
  secretName: string;
  /** Destination API domain authorized to receive the injected credential. */
  domain: string;
  /** Guest environment variable receiving only the opaque placeholder (defaults to `secretName`). */
  envVar?: string;
  /** Outbound HTTP header injected by the host egress gateway (defaults to `Authorization`). */
  headerName?: string;
  /** Optional explicit placeholder string (defaults to `ring0_ph_<lower>`). */
  placeholder?: string;
  /** Optional HTTP method filter. */
  methods?: string[];
  /** Optional URL path prefix filter. */
  pathPrefix?: string;
}

export interface SafeYoloWorkerBaseConfig {
  client?: Ring0Client;
  apiUrl?: string;
  edgeUrl?: string;
  apiKey?: string;
  size?: SandboxSize;
  region?: string;
  template?: string;
  fromSnapshot?: string;
  environment?: string;
  idleHibernateSecs?: number;
  hardTtlSecs?: number;
  maxLlmSpendUsd?: number;
  allowDomains?: readonly string[];
  vaultSecrets?: readonly VaultSecretRuleSpec[];
  budgets?: readonly BudgetRule[];
  approvals?: readonly ApprovalRule[];
  networkPolicy?: NetworkPolicy;
  envVars?: Record<string, string>;
  volumes?: VolumeMountSpec[];
  vlan?: string;
  rewindBufferSize?: number;
  hibernateBetweenTurns?: boolean;
}

function sanitizeSegment(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function shellQuote(arg: string): string {
  return `'${String(arg).replace(/'/g, `'\\''`)}'`;
}

function isSandboxNotRunningError(err: unknown): boolean {
  if (!(err instanceof Ring0Error)) return false;
  const code = (err.code ?? "").toLowerCase();
  const msg = (err.message ?? "").toLowerCase();
  if (msg.includes("desktop is not running")) return false;
  if (code === "sandbox_hibernated" || code === "sandbox_not_running") return true;
  return (
    (code === "invalid_state" ||
      code === "failed_precondition" ||
      code === "conflict" ||
      err.status === 400 ||
      err.status === 409 ||
      err.status === 412 ||
      err.status === 503) &&
    (msg.includes("not running") || msg.includes("hibernat"))
  );
}

function isNotFoundError(err: unknown): boolean {
  return err instanceof Ring0Error && (err.status === 404 || err.code === "not_found");
}

function isTerminalSandboxState(state: unknown): boolean {
  const s = String(state ?? "").toLowerCase();
  return s === "stopped" || s === "error" || s === "destroyed";
}

async function lookupSandboxesByExactNameOrId(
  client: Ring0Client,
  exactName: string,
  rawIdOrKey: string,
): Promise<Sandbox[]> {
  const listed = await client.listSandboxes({ name: exactName });
  const exactMatches = listed.filter(
    (s) => s.name === exactName && String(s.state) !== "destroyed",
  );
  if (exactMatches.length > 0) {
    return exactMatches;
  }
  if (rawIdOrKey.startsWith("sbx-")) {
    try {
      const byId = await client.getSandbox(rawIdOrKey);
      if (String(byId.state) !== "destroyed") {
        return [byId];
      }
    } catch (err: unknown) {
      if (!isNotFoundError(err)) throw err;
    }
  }
  return [];
}

export function buildWorkerSafeYoloPolicy(config: {
  allowDomains?: readonly string[];
  vaultSecrets?: readonly VaultSecretRuleSpec[];
  budgets?: readonly BudgetRule[];
  approvals?: readonly ApprovalRule[];
  networkPolicy?: NetworkPolicy;
  envVars?: Record<string, string>;
  maxLlmSpendUsd?: number;
}): { networkPolicy: NetworkPolicy; envVars: Record<string, string> } {
  const base = config.networkPolicy;
  const allowSet = new Set<string>(base?.allow_domains ?? []);
  for (const d of config.allowDomains ?? []) {
    const clean = d.trim();
    if (clean) allowSet.add(clean);
  }

  const envVars: Record<string, string> = { ...(config.envVars ?? {}) };
  const credentials: CredentialRule[] = [...(base?.credentials ?? [])];

  for (const spec of config.vaultSecrets ?? []) {
    const secretName = spec.secretName.trim();
    const domain = spec.domain.trim();
    if (!secretName || !domain) {
      throw new Error("VaultSecretRuleSpec requires non-empty secretName and domain");
    }
    allowSet.add(domain);
    const placeholder = spec.placeholder ?? `ring0_ph_${sanitizeSegment(secretName) || "secret"}`;
    credentials.push({
      domain,
      methods: spec.methods ?? [],
      path_prefix: spec.pathPrefix ?? "",
      header_name: spec.headerName ?? "Authorization",
      placeholder,
      secret_ref: secretName.startsWith("secret:") ? secretName : `secret:${secretName}`,
    });
    const envVar = (spec.envVar ?? secretName).trim();
    if (envVar && !(envVar in envVars)) {
      envVars[envVar] = placeholder;
    }
  }

  const doomLoopGuard =
    config.maxLlmSpendUsd !== undefined
      ? {
          ...(base?.doom_loop_guard ?? {}),
          enabled: true,
          max_spend_usd: config.maxLlmSpendUsd,
        }
      : base?.doom_loop_guard;

  return {
    networkPolicy: {
      ...(base ?? {}),
      outbound: base?.outbound ?? "allow",
      inbound: base?.inbound ?? "ring0-only",
      allow_domains: Array.from(allowSet),
      credentials,
      budgets: [...(base?.budgets ?? []), ...(config.budgets ?? [])],
      approvals: [...(base?.approvals ?? []), ...(config.approvals ?? [])],
      ...(doomLoopGuard !== undefined ? { doom_loop_guard: doomLoopGuard } : {}),
    },
    envVars,
  };
}

function resolveClient(cfg: SafeYoloWorkerBaseConfig): Ring0Client {
  return (
    cfg.client ??
    new Ring0Client({
      apiUrl: cfg.apiUrl,
      edgeUrl: cfg.edgeUrl,
      apiKey: cfg.apiKey,
    })
  );
}

// ============================================================================
// 1. Claude Managed Agents Self-Hosted Worker Controller
// ============================================================================

export interface ClaudeManagedAgentWorkerConfig extends SafeYoloWorkerBaseConfig {
  /** Org Vault secret name for Anthropic API key (default: `"ANTHROPIC_API_KEY"`). */
  anthropicSecretName?: string;
  /** Default workspace directory inside the microVM (default: `"/workspace"`). */
  workspaceDir?: string;
}

export type ClaudeManagedToolCall =
  | { type: "bash"; cmd: string; cwd?: string; timeoutSecs?: number }
  | { type: "read_file"; path: string; maxBytes?: number }
  | { type: "write_file"; path: string; content: string; mode?: number };

export interface ClaudeManagedToolResult {
  sessionId: string;
  sandboxId: string;
  ok: boolean;
  output: string;
  exitCode?: number;
  hibernatedAfterTurn: boolean;
  hibernateError?: string;
}

/**
 * Self-hosted worker controller wiring Claude Managed Agents sessions onto isolated
 * ring0.run microVMs with Safe YOLO host-side Anthropic key injection and between-turn hibernation.
 */
export class ClaudeManagedAgentWorker {
  readonly client: Ring0Client;
  readonly config: ClaudeManagedAgentWorkerConfig;
  private readonly sessions = new Map<string, Sandbox>();
  private readonly pendingSessions = new Map<string, Promise<Sandbox>>();
  private readonly lastActivityMs = new Map<string, number>();
  private readonly activeTurns = new Map<string, number>();
  private readonly pendingHibernate = new Map<string, boolean>();

  constructor(config: ClaudeManagedAgentWorkerConfig = {}) {
    this.config = config;
    this.client = resolveClient(config);
  }

  /** Provision or re-attach a Safe YOLO microVM bound to a Claude Managed Agents `sessionId`. */
  async getOrCreateSession(sessionId: string): Promise<Sandbox> {
    const cached = this.sessions.get(sessionId);
    const idleSecs = cached?.idle_hibernate_secs ?? this.config.idleHibernateSecs ?? 300;
    const lastActive = this.lastActivityMs.get(sessionId) ?? 0;
    const maybeStale =
      cached !== undefined &&
      cached.state === "running" &&
      idleSecs > 0 &&
      lastActive > 0 &&
      Date.now() - lastActive >= idleSecs * 1000;

    if (cached && cached.state !== "hibernated" && !isTerminalSandboxState(cached.state) && !maybeStale) {
      return cached;
    }

    const inflight = this.pendingSessions.get(sessionId);
    if (inflight) {
      return inflight;
    }

    const promise = this.acquireSession(sessionId, cached, maybeStale).finally(() => {
      if (this.pendingSessions.get(sessionId) === promise) {
        this.pendingSessions.delete(sessionId);
      }
    });
    this.pendingSessions.set(sessionId, promise);
    return promise;
  }

  private evictSession(sessionId: string): void {
    this.sessions.delete(sessionId);
    this.lastActivityMs.delete(sessionId);
  }

  private async acquireSession(
    sessionId: string,
    cached: Sandbox | undefined,
    maybeStale: boolean,
  ): Promise<Sandbox> {
    if (cached) {
      let current: Sandbox | undefined = cached;
      if (isTerminalSandboxState(current.state)) {
        this.evictSession(sessionId);
        current = undefined;
      } else if (maybeStale) {
        try {
          current = await this.client.getSandbox(cached.id);
          if (isTerminalSandboxState(current.state)) {
            this.evictSession(sessionId);
            current = undefined;
          } else {
            this.sessions.set(sessionId, current);
          }
        } catch (err: unknown) {
          if (isNotFoundError(err)) {
            this.evictSession(sessionId);
            current = undefined;
          } else {
            throw err;
          }
        }
      }
      if (current) {
        if (current.state === "hibernated") {
          try {
            const woke = await this.client.wakeSandbox(current.id);
            this.sessions.set(sessionId, woke.sandbox);
            this.lastActivityMs.set(sessionId, Date.now());
            return woke.sandbox;
          } catch (err: unknown) {
            if (isNotFoundError(err)) {
              this.evictSession(sessionId);
            } else {
              throw err;
            }
          }
        } else {
          this.lastActivityMs.set(sessionId, Date.now());
          return current;
        }
      }
    }

    const sandboxName = `claude-managed-${sessionId}`;
    const existing = await this.client.listSandboxes({ name: sandboxName });
    const match = existing.find(
      (s) => s.name === sandboxName && (s.state === "running" || s.state === "hibernated"),
    );
    if (match) {
      const ready =
        match.state === "hibernated" ? (await this.client.wakeSandbox(match.id)).sandbox : match;
      this.sessions.set(sessionId, ready);
      this.lastActivityMs.set(sessionId, Date.now());
      return ready;
    }

    const anthropicSecret = this.config.anthropicSecretName ?? "ANTHROPIC_API_KEY";
    const { networkPolicy, envVars } = buildWorkerSafeYoloPolicy({
      allowDomains: ["api.anthropic.com", ...(this.config.allowDomains ?? [])],
      vaultSecrets: [
        {
          secretName: anthropicSecret,
          envVar: "ANTHROPIC_API_KEY",
          domain: "api.anthropic.com",
          headerName: "x-api-key",
          methods: ["POST"],
          pathPrefix: "/v1/",
        },
        ...(this.config.vaultSecrets ?? []),
      ],
      budgets: this.config.budgets,
      approvals: this.config.approvals,
      networkPolicy: this.config.networkPolicy,
      envVars: this.config.envVars,
      maxLlmSpendUsd: this.config.maxLlmSpendUsd,
    });

    const created = await this.client.createSandbox({
      name: sandboxName,
      size: this.config.size ?? "small",
      region: this.config.region,
      template: this.config.template,
      from_snapshot: this.config.fromSnapshot,
      environment: this.config.environment,
      idle_hibernate_secs: this.config.idleHibernateSecs ?? 300,
      hard_ttl_secs: this.config.hardTtlSecs ?? 86400,
      env_vars: envVars,
      network_policy: networkPolicy,
      max_llm_spend_usd: this.config.maxLlmSpendUsd,
      volumes: this.config.volumes,
      vlan: this.config.vlan,
      rewind_buffer_size: this.config.rewindBufferSize ?? 8,
    });
    this.sessions.set(sessionId, created);
    this.lastActivityMs.set(sessionId, Date.now());
    return created;
  }

  private async refreshAndWakeSession(sessionId: string, sandboxId: string): Promise<Sandbox | null> {
    const inflight = this.pendingSessions.get(sessionId);
    if (inflight) {
      return inflight;
    }
    const promise = (async () => {
      let fresh: Sandbox;
      try {
        fresh = await this.client.getSandbox(sandboxId);
      } catch (err: unknown) {
        if (isNotFoundError(err)) {
          this.evictSession(sessionId);
          return null;
        }
        throw err;
      }
      if (isTerminalSandboxState(fresh.state)) {
        this.evictSession(sessionId);
        return null;
      }
      this.sessions.set(sessionId, fresh);
      if (fresh.state === "hibernated") {
        const woke = await this.client.wakeSandbox(fresh.id);
        this.sessions.set(sessionId, woke.sandbox);
        this.lastActivityMs.set(sessionId, Date.now());
        return woke.sandbox;
      }
      return fresh;
    })().finally(() => {
      if (this.pendingSessions.get(sessionId) === promise) {
        this.pendingSessions.delete(sessionId);
      }
    });
    this.pendingSessions.set(sessionId, promise as Promise<Sandbox>);
    const updated = await promise;
    return updated && updated.state === "running" ? updated : null;
  }

  /** Execute a single managed-agent tool turn and optionally hibernate immediately after. */
  async runToolTurn(
    sessionId: string,
    call: ClaudeManagedToolCall,
    opts: { hibernateAfter?: boolean } = {},
  ): Promise<ClaudeManagedToolResult> {
    this.activeTurns.set(sessionId, (this.activeTurns.get(sessionId) ?? 0) + 1);
    const shouldHibernate = opts.hibernateAfter ?? this.config.hibernateBetweenTurns ?? true;
    let sbx: Sandbox | undefined;
    let ok = true;
    let output = "";
    let exitCode: number | undefined;
    let hibernatedAfterTurn = false;
    let hibernateError: string | undefined;

    const executeCall = async (sandboxId: string): Promise<void> => {
      if (call.type === "bash") {
        const res = await this.client.exec(sandboxId, {
          cmd: call.cmd,
          cwd: call.cwd ?? this.config.workspaceDir ?? "/workspace",
          timeout_secs: call.timeoutSecs ?? 120,
        });
        ok = res.exit_code === 0 && !res.timed_out;
        exitCode = res.exit_code;
        output = res.stderr ? `${res.stdout}${res.stderr}` : res.stdout;
      } else if (call.type === "read_file") {
        const res = await this.client.readFile(sandboxId, call.path, { max_bytes: call.maxBytes });
        output = res.content_utf8 ?? res.content_base64;
      } else {
        const res = await this.client.writeFile(sandboxId, {
          path: call.path,
          content: call.content,
          mode: call.mode,
        });
        output = `wrote ${res.bytes_written} bytes to ${res.path}`;
      }
      this.lastActivityMs.set(sessionId, Date.now());
    };

    try {
      sbx = await this.getOrCreateSession(sessionId);
      try {
        await executeCall(sbx.id);
      } catch (err: unknown) {
        if (isNotFoundError(err)) {
          this.evictSession(sessionId);
          throw err;
        }
        if (!isSandboxNotRunningError(err)) {
          throw err;
        }
        const woken = await this.refreshAndWakeSession(sessionId, sbx.id);
        if (!woken) {
          throw err;
        }
        sbx = woken;
        await executeCall(sbx.id);
      }
    } finally {
      const remaining = Math.max(0, (this.activeTurns.get(sessionId) ?? 1) - 1);
      if (remaining > 0) {
        this.activeTurns.set(sessionId, remaining);
        if (shouldHibernate) {
          this.pendingHibernate.set(sessionId, true);
        }
      } else {
        this.activeTurns.delete(sessionId);
        const deferredHibernate = this.pendingHibernate.get(sessionId) ?? false;
        this.pendingHibernate.delete(sessionId);
        const doHibernate =
          sbx !== undefined &&
          this.sessions.get(sessionId)?.id === sbx.id &&
          (shouldHibernate || (opts.hibernateAfter !== false && deferredHibernate));
        if (doHibernate && sbx) {
          try {
            const hib = await this.client.hibernateSandbox(sbx.id);
            this.sessions.set(sessionId, hib.sandbox);
            hibernatedAfterTurn = true;
          } catch (hibErr: unknown) {
            hibernatedAfterTurn = false;
            hibernateError = hibErr instanceof Error ? hibErr.message : String(hibErr);
          }
        }
      }
    }

    return {
      sessionId,
      sandboxId: sbx.id,
      ok,
      output,
      exitCode,
      hibernatedAfterTurn,
      ...(hibernateError !== undefined ? { hibernateError } : {}),
    };
  }

  /** Fork a managed session via live RAM+disk copy-on-write clone for parallel task evaluation. */
  async forkSession(
    sessionId: string,
    newSessionId: string,
    mode: ForkMode = "live_ram_and_disk",
  ): Promise<Sandbox> {
    const parent = await this.getOrCreateSession(sessionId);
    const forked = await this.client.forkSandbox(parent.id, {
      name: `claude-managed-${newSessionId}`,
      mode,
    });
    this.sessions.set(newSessionId, forked);
    this.lastActivityMs.set(newSessionId, Date.now());
    return forked;
  }

  /**
   * Permanently destroy a managed session microVM.
   * Falls back to looking up the deterministic sandbox name via the API when the process-local
   * cache is empty so cleanup works cleanly across controller restarts.
   */
  async terminateSession(sessionId: string): Promise<DestroySandboxResult> {
    const inflight = this.pendingSessions.get(sessionId);
    if (inflight) {
      await inflight.catch(() => {});
    }

    const cached = this.sessions.get(sessionId);
    this.sessions.delete(sessionId);
    this.lastActivityMs.delete(sessionId);
    this.pendingHibernate.delete(sessionId);

    if (cached) {
      try {
        await this.client.destroySandbox(cached.id);
        return { destroyed: true, found: true, sandboxId: cached.id };
      } catch (err: unknown) {
        if (isNotFoundError(err)) {
          return { destroyed: false, found: false, sandboxId: cached.id };
        }
        throw err;
      }
    }

    const sandboxName = `claude-managed-${sessionId}`;
    const matches = await lookupSandboxesByExactNameOrId(this.client, sandboxName, sessionId);
    if (matches.length === 0) {
      return { destroyed: false, found: false };
    }

    let destroyedAny = false;
    let firstId: string | undefined;
    for (const sbx of matches) {
      firstId = firstId ?? sbx.id;
      try {
        await this.client.destroySandbox(sbx.id);
        destroyedAny = true;
      } catch (err: unknown) {
        if (!isNotFoundError(err)) throw err;
      }
    }
    return { destroyed: destroyedAny, found: destroyedAny, sandboxId: firstId };
  }
}

export function createClaudeManagedAgentWorker(
  config: ClaudeManagedAgentWorkerConfig = {},
): ClaudeManagedAgentWorker {
  return new ClaudeManagedAgentWorker(config);
}

// ============================================================================
// 2. Cursor Self-Hosted Machines Bridge
// ============================================================================

export interface CursorMachineBridgeConfig extends SafeYoloWorkerBaseConfig {
  /** Default repository workspace mount directory (default: `"/workspace"`). */
  workspaceDir?: string;
}

export interface ProvisionCursorMachineOptions {
  machineId: string;
  repoUrl?: string;
  branch?: string;
  snapshotId?: string;
  size?: SandboxSize;
}

export interface CursorMachineHandle {
  readonly machineId: string;
  readonly sandboxId: string;
  readonly sshCommand: string;
  readonly previewBaseUrl: string;
  state: Sandbox["state"];
}

/**
 * Self-hosted Cursor Machines worker bridge backed by ring0.run bare-metal microVMs
 * with Wake-on-HTTP preview URLs, suspend/resume hibernation, and live fork cloning.
 */
export class CursorMachineBridge {
  readonly client: Ring0Client;
  readonly config: CursorMachineBridgeConfig;
  private readonly machines = new Map<string, Sandbox>();
  private readonly pendingProvisions = new Map<string, Promise<CursorMachineHandle>>();
  private readonly pendingWakes = new Map<string, Promise<Sandbox>>();
  private readonly lastActivityMs = new Map<string, number>();

  constructor(config: CursorMachineBridgeConfig = {}) {
    this.config = config;
    this.client = resolveClient(config);
  }

  async provisionMachine(opts: ProvisionCursorMachineOptions): Promise<CursorMachineHandle> {
    const inflight = this.pendingProvisions.get(opts.machineId);
    if (inflight) {
      return inflight;
    }

    const promise = this.doProvisionMachine(opts).finally(() => {
      if (this.pendingProvisions.get(opts.machineId) === promise) {
        this.pendingProvisions.delete(opts.machineId);
      }
    });
    this.pendingProvisions.set(opts.machineId, promise);
    return promise;
  }

  private evictMachine(machineId: string): void {
    this.machines.delete(machineId);
    this.lastActivityMs.delete(machineId);
  }

  private async doProvisionMachine(opts: ProvisionCursorMachineOptions): Promise<CursorMachineHandle> {
    const cached = this.machines.get(opts.machineId);
    if (cached) {
      if (isTerminalSandboxState(cached.state)) {
        this.evictMachine(opts.machineId);
      } else {
        try {
          let current = await this.client.getSandbox(cached.id);
          if (isTerminalSandboxState(current.state)) {
            this.evictMachine(opts.machineId);
          } else {
            if (current.state === "hibernated") {
              current = await this.wakeMachine(opts.machineId, current.id);
            } else {
              this.machines.set(opts.machineId, current);
              this.lastActivityMs.set(opts.machineId, Date.now());
            }
            return this.toHandle(opts.machineId, current);
          }
        } catch (err: unknown) {
          if (isNotFoundError(err)) {
            this.evictMachine(opts.machineId);
          } else {
            throw err;
          }
        }
      }
    }

    const sandboxName = `cursor-machine-${opts.machineId}`;
    const existing = await this.client.listSandboxes({ name: sandboxName });
    const match = existing.find(
      (s) => s.name === sandboxName && (s.state === "running" || s.state === "hibernated"),
    );
    if (match) {
      const ready =
        match.state === "hibernated" ? await this.wakeMachine(opts.machineId, match.id) : match;
      this.machines.set(opts.machineId, ready);
      this.lastActivityMs.set(opts.machineId, Date.now());
      return this.toHandle(opts.machineId, ready);
    }

    const { networkPolicy, envVars } = buildWorkerSafeYoloPolicy({
      allowDomains: [
        "api2.cursor.sh",
        "github.com",
        "api.github.com",
        ...(this.config.allowDomains ?? []),
      ],
      vaultSecrets: this.config.vaultSecrets,
      budgets: this.config.budgets,
      approvals: this.config.approvals,
      networkPolicy: this.config.networkPolicy,
      envVars: this.config.envVars,
      maxLlmSpendUsd: this.config.maxLlmSpendUsd,
    });

    const sbx = await this.client.createSandbox({
      name: sandboxName,
      size: opts.size ?? this.config.size ?? "default",
      region: this.config.region,
      template: this.config.template,
      from_snapshot: opts.snapshotId ?? this.config.fromSnapshot,
      environment: this.config.environment,
      idle_hibernate_secs: this.config.idleHibernateSecs ?? 600,
      hard_ttl_secs: this.config.hardTtlSecs ?? 86400,
      env_vars: Object.keys(envVars).length > 0 ? envVars : undefined,
      network_policy: networkPolicy,
      max_llm_spend_usd: this.config.maxLlmSpendUsd,
      volumes: this.config.volumes,
      vlan: this.config.vlan,
      rewind_buffer_size: this.config.rewindBufferSize ?? 8,
    });

    if (opts.repoUrl) {
      const targetDir = this.config.workspaceDir ?? "/workspace";
      const cloneArgs = opts.branch
        ? `git clone --branch ${shellQuote(opts.branch)} --depth 1 ${shellQuote(opts.repoUrl)} ${shellQuote(targetDir)}`
        : `git clone --depth 1 ${shellQuote(opts.repoUrl)} ${shellQuote(targetDir)}`;
      try {
        const res = await this.client.exec(sbx.id, { cmd: cloneArgs, timeout_secs: 180 });
        if (res.exit_code !== 0) {
          throw new Error(`Failed cloning ${opts.repoUrl}: ${res.stderr || res.stdout}`);
        }
      } catch (cloneErr: unknown) {
        this.evictMachine(opts.machineId);
        await this.client.destroySandbox(sbx.id).catch(() => {});
        throw cloneErr;
      }
    }

    this.machines.set(opts.machineId, sbx);
    this.lastActivityMs.set(opts.machineId, Date.now());
    return this.toHandle(opts.machineId, sbx);
  }

  private async wakeMachine(machineId: string, sandboxId: string): Promise<Sandbox> {
    const inflight = this.pendingWakes.get(machineId);
    if (inflight) {
      return inflight;
    }
    const promise = this.client
      .wakeSandbox(sandboxId)
      .then((woke) => {
        this.machines.set(machineId, woke.sandbox);
        this.lastActivityMs.set(machineId, Date.now());
        return woke.sandbox;
      })
      .finally(() => {
        if (this.pendingWakes.get(machineId) === promise) {
          this.pendingWakes.delete(machineId);
        }
      });
    this.pendingWakes.set(machineId, promise);
    return promise;
  }

  private async requireAwake(machineId: string): Promise<Sandbox> {
    let sbx = this.machines.get(machineId);
    if (!sbx) {
      throw new Error(`Unknown Cursor machine '${machineId}'; call provisionMachine() first`);
    }
    if (isTerminalSandboxState(sbx.state)) {
      this.evictMachine(machineId);
      throw new Error(
        `Cursor machine '${machineId}' sandbox '${sbx.id}' is in terminal state '${sbx.state}'; call provisionMachine() to recreate it`,
      );
    }
    const idleSecs = sbx.idle_hibernate_secs ?? this.config.idleHibernateSecs ?? 600;
    const lastActive = this.lastActivityMs.get(machineId) ?? 0;
    if (
      sbx.state === "running" &&
      idleSecs > 0 &&
      lastActive > 0 &&
      Date.now() - lastActive >= idleSecs * 1000
    ) {
      try {
        sbx = await this.client.getSandbox(sbx.id);
      } catch (err: unknown) {
        if (isNotFoundError(err)) {
          this.evictMachine(machineId);
          throw new Error(
            `Cursor machine '${machineId}' sandbox '${sbx.id}' no longer exists; call provisionMachine() to recreate it`,
          );
        }
        throw err;
      }
      if (isTerminalSandboxState(sbx.state)) {
        this.evictMachine(machineId);
        throw new Error(
          `Cursor machine '${machineId}' sandbox '${sbx.id}' is in terminal state '${sbx.state}'; call provisionMachine() to recreate it`,
        );
      }
      this.machines.set(machineId, sbx);
    }
    if (sbx.state === "hibernated") {
      try {
        sbx = await this.wakeMachine(machineId, sbx.id);
      } catch (err: unknown) {
        if (isNotFoundError(err)) {
          this.evictMachine(machineId);
          throw new Error(
            `Cursor machine '${machineId}' sandbox '${sbx.id}' no longer exists; call provisionMachine() to recreate it`,
          );
        }
        throw err;
      }
    }
    return sbx;
  }

  private async withAwakeMachine<T>(
    machineId: string,
    fn: (sbx: Sandbox) => Promise<T>,
  ): Promise<T> {
    const sbx = await this.requireAwake(machineId);
    try {
      const res = await fn(sbx);
      this.lastActivityMs.set(machineId, Date.now());
      return res;
    } catch (err: unknown) {
      if (isNotFoundError(err)) {
        this.evictMachine(machineId);
        throw err;
      }
      if (!isSandboxNotRunningError(err)) {
        throw err;
      }
      let fresh: Sandbox;
      try {
        fresh = await this.client.getSandbox(sbx.id);
      } catch (getErr: unknown) {
        if (isNotFoundError(getErr)) {
          this.evictMachine(machineId);
        }
        throw getErr;
      }
      if (isTerminalSandboxState(fresh.state)) {
        this.evictMachine(machineId);
        throw err;
      }
      this.machines.set(machineId, fresh);
      let ready: Sandbox;
      if (fresh.state === "hibernated") {
        ready = await this.wakeMachine(machineId, fresh.id);
      } else if (fresh.state === "running") {
        ready = fresh;
      } else {
        throw err;
      }
      const retryRes = await fn(ready);
      this.lastActivityMs.set(machineId, Date.now());
      return retryRes;
    }
  }

  async execTask(
    machineId: string,
    cmd: string,
    opts: { cwd?: string; timeoutSecs?: number } = {},
  ): Promise<ExecResponse> {
    return this.withAwakeMachine(machineId, (sbx) =>
      this.client.exec(sbx.id, {
        cmd,
        cwd: opts.cwd ?? this.config.workspaceDir ?? "/workspace",
        timeout_secs: opts.timeoutSecs ?? 120,
      }),
    );
  }

  async syncFile(machineId: string, path: string, content: string): Promise<WriteFileResponse> {
    return this.withAwakeMachine(machineId, (sbx) =>
      this.client.writeFile(sbx.id, { path, content }),
    );
  }

  async readFile(machineId: string, path: string): Promise<ReadFileResponse> {
    return this.withAwakeMachine(machineId, (sbx) => this.client.readFile(sbx.id, path));
  }

  getPreviewUrl(machineId: string, port: number, subpath = ""): string {
    const sbx = this.machines.get(machineId);
    if (!sbx) {
      throw new Error(`Unknown Cursor machine '${machineId}'`);
    }
    return this.client.previewUrl(sbx.id, port, subpath);
  }

  async mintPreviewToken(
    machineId: string,
    port: number,
    ttlSecs = 3600,
  ): Promise<PreviewTokenResponse> {
    const sbx = this.machines.get(machineId);
    if (!sbx) {
      throw new Error(`Unknown Cursor machine '${machineId}'`);
    }
    return this.client.createPreviewToken(sbx.id, { port, ttl_secs: ttlSecs });
  }

  async suspendMachine(machineId: string): Promise<HibernateResponse> {
    const sbx = this.machines.get(machineId);
    if (!sbx) throw new Error(`Unknown Cursor machine '${machineId}'`);
    const res = await this.client.hibernateSandbox(sbx.id);
    this.machines.set(machineId, res.sandbox);
    return res;
  }

  async resumeMachine(machineId: string): Promise<WakeResponse> {
    const sbx = this.machines.get(machineId);
    if (!sbx) throw new Error(`Unknown Cursor machine '${machineId}'`);
    const res = await this.client.wakeSandbox(sbx.id);
    this.machines.set(machineId, res.sandbox);
    this.lastActivityMs.set(machineId, Date.now());
    return res;
  }

  async cloneMachine(
    sourceMachineId: string,
    cloneMachineId: string,
    mode: ForkMode = "live_ram_and_disk",
  ): Promise<CursorMachineHandle> {
    const src = await this.requireAwake(sourceMachineId);
    const forked = await this.client.forkSandbox(src.id, {
      name: `cursor-machine-${cloneMachineId}`,
      mode,
    });
    this.machines.set(cloneMachineId, forked);
    this.lastActivityMs.set(cloneMachineId, Date.now());
    return this.toHandle(cloneMachineId, forked);
  }

  /**
   * Permanently destroy a Cursor machine microVM.
   * Falls back to looking up the deterministic sandbox name via the API when the process-local
   * cache is empty so teardown works across process restarts.
   */
  async destroyMachine(machineId: string): Promise<DestroySandboxResult> {
    const inflight = this.pendingProvisions.get(machineId);
    if (inflight) {
      await inflight.catch(() => {});
    }

    const cached = this.machines.get(machineId);
    this.evictMachine(machineId);

    const targetIds: string[] = [];
    const seen = new Set<string>();
    if (cached) {
      seen.add(cached.id);
      targetIds.push(cached.id);
    }

    const sandboxName = `cursor-machine-${machineId}`;
    const matches = await lookupSandboxesByExactNameOrId(this.client, sandboxName, machineId);
    for (const sbx of matches) {
      if (!seen.has(sbx.id)) {
        seen.add(sbx.id);
        targetIds.push(sbx.id);
      }
    }

    if (targetIds.length === 0) {
      return { destroyed: false, found: false };
    }

    let destroyedAny = false;
    let firstId: string | undefined = cached?.id;
    for (const sbxId of targetIds) {
      firstId = firstId ?? sbxId;
      try {
        await this.client.destroySandbox(sbxId);
        destroyedAny = true;
      } catch (err: unknown) {
        if (!isNotFoundError(err)) throw err;
      }
    }
    return { destroyed: destroyedAny, found: destroyedAny, sandboxId: firstId };
  }

  private toHandle(machineId: string, sbx: Sandbox): CursorMachineHandle {
    return {
      machineId,
      sandboxId: sbx.id,
      sshCommand: sbx.ssh_command,
      previewBaseUrl: sbx.preview_base_url,
      state: sbx.state,
    };
  }
}

export function createCursorMachineBridge(
  config: CursorMachineBridgeConfig = {},
): CursorMachineBridge {
  return new CursorMachineBridge(config);
}

// ============================================================================
// 3. OpenAI Agents SDK Shell & Computer Tool Runner
// ============================================================================

export interface OpenAIAgentsRunnerConfig extends SafeYoloWorkerBaseConfig {
  /** Org Vault secret name for OpenAI API key (default: `"OPENAI_API_KEY"`). */
  openaiSecretName?: string;
  /** Default workspace directory (default: `"/workspace"`). */
  workspaceDir?: string;
  /** Enable on-demand 1080p virtual desktop for computer-use tool calls. */
  enableComputerTool?: boolean;
  desktopOptions?: DesktopStartRequest;
}

export type OpenAIComputerAction =
  | { type: "screenshot"; format?: ScreenshotFormat }
  | { type: "click"; x: number; y: number; button?: 1 | 2 | 3 }
  | { type: "double_click"; x: number; y: number; button?: 1 | 2 | 3 }
  | { type: "move"; x: number; y: number }
  | { type: "type"; text: string }
  | { type: "keypress"; key: string }
  | { type: "scroll"; x?: number; y?: number; deltaY: number };

export interface OpenAIComputerActionResult {
  sandboxId: string;
  action: OpenAIComputerAction["type"];
  screenshot?: DesktopScreenshotResponse;
  durationMs?: number;
  ok: boolean;
}

/**
 * OpenAI Agents SDK shell and computer-use tool runner backed by a Safe YOLO ring0.run microVM.
 */
export class OpenAIAgentsSandboxRunner {
  readonly client: Ring0Client;
  readonly config: OpenAIAgentsRunnerConfig;
  private sandbox?: Sandbox;
  private pendingStart?: Promise<Sandbox>;
  private pendingDesktopStart?: Promise<void>;
  private lastActivityMs = 0;
  private desktopStarted = false;

  constructor(config: OpenAIAgentsRunnerConfig = {}) {
    this.config = config;
    this.client = resolveClient(config);
  }

  get sandboxId(): string | undefined {
    return this.sandbox?.id;
  }

  async start(name = "openai-agents-worker"): Promise<Sandbox> {
    const idleSecs = this.sandbox?.idle_hibernate_secs ?? this.config.idleHibernateSecs ?? 300;
    const maybeStale =
      this.sandbox !== undefined &&
      this.sandbox.state === "running" &&
      idleSecs > 0 &&
      this.lastActivityMs > 0 &&
      Date.now() - this.lastActivityMs >= idleSecs * 1000;

    if (this.sandbox && this.sandbox.state !== "hibernated" && !isTerminalSandboxState(this.sandbox.state) && !maybeStale) {
      return this.sandbox;
    }

    if (this.pendingStart) {
      return this.pendingStart;
    }

    const promise = this.doStart(name, maybeStale).finally(() => {
      if (this.pendingStart === promise) {
        this.pendingStart = undefined;
      }
    });
    this.pendingStart = promise;
    return promise;
  }

  private clearLocalState(): void {
    this.sandbox = undefined;
    this.lastActivityMs = 0;
    this.desktopStarted = false;
  }

  private async doStart(name: string, maybeStale: boolean): Promise<Sandbox> {
    if (this.sandbox) {
      if (isTerminalSandboxState(this.sandbox.state)) {
        this.clearLocalState();
      } else if (maybeStale) {
        try {
          const fresh = await this.client.getSandbox(this.sandbox.id);
          if (isTerminalSandboxState(fresh.state)) {
            this.clearLocalState();
          } else {
            this.sandbox = fresh;
          }
        } catch (err: unknown) {
          if (isNotFoundError(err)) {
            this.clearLocalState();
          } else {
            throw err;
          }
        }
      }
      if (this.sandbox) {
        if (this.sandbox.state === "hibernated") {
          try {
            this.sandbox = (await this.client.wakeSandbox(this.sandbox.id)).sandbox;
            this.lastActivityMs = Date.now();
            return this.sandbox;
          } catch (err: unknown) {
            if (isNotFoundError(err)) {
              this.clearLocalState();
            } else {
              throw err;
            }
          }
        } else {
          this.lastActivityMs = Date.now();
          return this.sandbox;
        }
      }
    }

    const secretName = this.config.openaiSecretName ?? "OPENAI_API_KEY";
    const { networkPolicy, envVars } = buildWorkerSafeYoloPolicy({
      allowDomains: ["api.openai.com", ...(this.config.allowDomains ?? [])],
      vaultSecrets: [
        {
          secretName,
          envVar: "OPENAI_API_KEY",
          domain: "api.openai.com",
          headerName: "Authorization",
          methods: ["POST"],
          pathPrefix: "/v1/",
        },
        ...(this.config.vaultSecrets ?? []),
      ],
      budgets: this.config.budgets,
      approvals: this.config.approvals,
      networkPolicy: this.config.networkPolicy,
      envVars: this.config.envVars,
      maxLlmSpendUsd: this.config.maxLlmSpendUsd,
    });

    this.sandbox = await this.client.createSandbox({
      name,
      size: this.config.size ?? "small",
      region: this.config.region,
      template: this.config.template,
      from_snapshot: this.config.fromSnapshot,
      environment: this.config.environment,
      idle_hibernate_secs: this.config.idleHibernateSecs ?? 300,
      hard_ttl_secs: this.config.hardTtlSecs ?? 86400,
      env_vars: envVars,
      network_policy: networkPolicy,
      max_llm_spend_usd: this.config.maxLlmSpendUsd,
      volumes: this.config.volumes,
      vlan: this.config.vlan,
      rewind_buffer_size: this.config.rewindBufferSize ?? 8,
    });
    this.lastActivityMs = Date.now();
    return this.sandbox;
  }

  private async withAwakeSandbox<T>(fn: (sbx: Sandbox) => Promise<T>): Promise<T> {
    const sbx = await this.start();
    try {
      const res = await fn(sbx);
      this.lastActivityMs = Date.now();
      return res;
    } catch (err: unknown) {
      if (isNotFoundError(err)) {
        this.clearLocalState();
        throw err;
      }
      if (!isSandboxNotRunningError(err)) {
        throw err;
      }
      let fresh: Sandbox;
      try {
        fresh = await this.client.getSandbox(sbx.id);
      } catch (getErr: unknown) {
        if (isNotFoundError(getErr)) {
          this.clearLocalState();
        }
        throw getErr;
      }
      if (isTerminalSandboxState(fresh.state)) {
        this.clearLocalState();
        throw err;
      }
      this.sandbox = fresh;
      let ready: Sandbox;
      if (fresh.state === "hibernated") {
        ready = await this.start();
      } else if (fresh.state === "running") {
        ready = fresh;
      } else {
        throw err;
      }
      const retryRes = await fn(ready);
      this.lastActivityMs = Date.now();
      return retryRes;
    }
  }

  /** Execute a shell tool command for the OpenAI Agents SDK `shell` tool handler. */
  async runShell(
    cmd: string,
    opts: { cwd?: string; timeoutSecs?: number } = {},
  ): Promise<ExecResponse> {
    return this.withAwakeSandbox((sbx) =>
      this.client.exec(sbx.id, {
        cmd,
        cwd: opts.cwd ?? this.config.workspaceDir ?? "/workspace",
        timeout_secs: opts.timeoutSecs ?? 60,
      }),
    );
  }

  private async ensureDesktopStarted(sandboxId: string): Promise<void> {
    if (this.desktopStarted) return;
    if (this.pendingDesktopStart) {
      await this.pendingDesktopStart;
      return;
    }
    const promise = this.client
      .startDesktop(sandboxId, this.config.desktopOptions ?? { width: 1280, height: 720, fps: 30 })
      .then(() => {
        this.desktopStarted = true;
      })
      .finally(() => {
        if (this.pendingDesktopStart === promise) {
          this.pendingDesktopStart = undefined;
        }
      });
    this.pendingDesktopStart = promise;
    await promise;
  }

  /** Execute a computer-use desktop action via the microVM virtual desktop API. */
  async runComputerAction(action: OpenAIComputerAction): Promise<OpenAIComputerActionResult> {
    return this.withAwakeSandbox(async (sbx) => {
      await this.ensureDesktopStarted(sbx.id);

      if (action.type === "screenshot") {
        const shot = await this.client.desktopScreenshot(sbx.id, { format: action.format ?? "png" });
        return { sandboxId: sbx.id, action: "screenshot", screenshot: shot, ok: true };
      }

      const mapped: DesktopInputAction =
        action.type === "click"
          ? { action: "mouse_click", x: action.x, y: action.y, button: action.button ?? 1 }
          : action.type === "double_click"
            ? { action: "mouse_click", x: action.x, y: action.y, button: action.button ?? 1, count: 2 }
            : action.type === "move"
              ? { action: "mouse_move", x: action.x, y: action.y }
              : action.type === "type"
                ? { action: "type_text", text: action.text }
                : action.type === "keypress"
                  ? { action: "key_press", key: action.key }
                  : {
                      action: "scroll",
                      x: action.x ?? 0,
                      y: action.y ?? 0,
                      delta_y: action.deltaY,
                    };

      const res = await this.client.desktopInput(sbx.id, mapped);
      return { sandboxId: sbx.id, action: action.type, durationMs: res.duration_ms, ok: true };
    });
  }

  /** Wake a hibernated microVM explicitly. */
  async wake(): Promise<WakeResponse | null> {
    if (!this.sandbox) return null;
    const res = await this.client.wakeSandbox(this.sandbox.id);
    this.sandbox = res.sandbox;
    this.lastActivityMs = Date.now();
    return res;
  }

  /** Hibernate the microVM between agent turns for zero idle compute billing. */
  async hibernate(): Promise<HibernateResponse | null> {
    if (!this.sandbox || this.sandbox.state !== "running") return null;
    const res = await this.client.hibernateSandbox(this.sandbox.id);
    this.sandbox = res.sandbox;
    return res;
  }

  async destroy(): Promise<void> {
    if (this.pendingStart) {
      await this.pendingStart.catch(() => {});
    }
    const targetId = this.sandbox?.id;
    if (!targetId) {
      this.clearLocalState();
      return;
    }
    try {
      await this.client.destroySandbox(targetId);
    } catch (err: unknown) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    this.clearLocalState();
  }
}

export function createOpenAIAgentsSandboxRunner(
  config: OpenAIAgentsRunnerConfig = {},
): OpenAIAgentsSandboxRunner {
  return new OpenAIAgentsSandboxRunner(config);
}

// ============================================================================
// 4. OpenCode Multi-Provider BYOK Workspace Adapter
// ============================================================================

export type OpenCodeProviderName = "anthropic" | "openai" | "openrouter" | "gemini";

export interface OpenCodeWorkspaceConfig extends SafeYoloWorkerBaseConfig {
  /** Which model providers to wire via host-side Vault injection (default: all four). */
  providers?: readonly OpenCodeProviderName[];
  /** Working directory inside the microVM (default: `"/root/app"`). */
  workspaceDir?: string;
}

const OPENCODE_PROVIDER_SPECS: Record<OpenCodeProviderName, VaultSecretRuleSpec> = {
  anthropic: {
    secretName: "ANTHROPIC_API_KEY",
    envVar: "ANTHROPIC_API_KEY",
    domain: "api.anthropic.com",
    headerName: "x-api-key",
    placeholder: "ring0_ph_ant",
  },
  openai: {
    secretName: "OPENAI_API_KEY",
    envVar: "OPENAI_API_KEY",
    domain: "api.openai.com",
    headerName: "Authorization",
    placeholder: "ring0_ph_oai",
  },
  openrouter: {
    secretName: "OPENROUTER_API_KEY",
    envVar: "OPENROUTER_API_KEY",
    domain: "openrouter.ai",
    headerName: "Authorization",
    placeholder: "ring0_ph_or",
  },
  gemini: {
    secretName: "GEMINI_API_KEY",
    envVar: "GOOGLE_GENERATIVE_AI_API_KEY",
    domain: "generativelanguage.googleapis.com",
    headerName: "x-goog-api-key",
    placeholder: "ring0_ph_gem",
  },
};

/**
 * OpenCode workspace adapter combining multi-provider Vault key injection, hot wake,
 * SSH TUI sessions, and parallel model-comparison live forks.
 */
export class OpenCodeWorkspaceAdapter {
  readonly client: Ring0Client;
  readonly config: OpenCodeWorkspaceConfig;
  private sandbox?: Sandbox;
  private pendingOpen?: Promise<Sandbox>;
  private lastActivityMs = 0;

  constructor(config: OpenCodeWorkspaceConfig = {}) {
    this.config = config;
    this.client = resolveClient(config);
  }

  get sandboxId(): string | undefined {
    return this.sandbox?.id;
  }

  get sshCommand(): string | undefined {
    return this.sandbox?.ssh_command;
  }

  async openWorkspace(name = "opencode-workspace"): Promise<Sandbox> {
    const idleSecs = this.sandbox?.idle_hibernate_secs ?? this.config.idleHibernateSecs ?? 600;
    const maybeStale =
      this.sandbox !== undefined &&
      this.sandbox.state === "running" &&
      idleSecs > 0 &&
      this.lastActivityMs > 0 &&
      Date.now() - this.lastActivityMs >= idleSecs * 1000;

    if (this.sandbox && this.sandbox.state !== "hibernated" && !isTerminalSandboxState(this.sandbox.state) && !maybeStale) {
      return this.sandbox;
    }

    if (this.pendingOpen) {
      return this.pendingOpen;
    }

    const promise = this.doOpenWorkspace(name, maybeStale).finally(() => {
      if (this.pendingOpen === promise) {
        this.pendingOpen = undefined;
      }
    });
    this.pendingOpen = promise;
    return promise;
  }

  private clearLocalState(): void {
    this.sandbox = undefined;
    this.lastActivityMs = 0;
  }

  private async doOpenWorkspace(name: string, maybeStale: boolean): Promise<Sandbox> {
    if (this.sandbox) {
      if (isTerminalSandboxState(this.sandbox.state)) {
        this.clearLocalState();
      } else if (maybeStale) {
        try {
          const fresh = await this.client.getSandbox(this.sandbox.id);
          if (isTerminalSandboxState(fresh.state)) {
            this.clearLocalState();
          } else {
            this.sandbox = fresh;
          }
        } catch (err: unknown) {
          if (isNotFoundError(err)) {
            this.clearLocalState();
          } else {
            throw err;
          }
        }
      }
      if (this.sandbox) {
        if (this.sandbox.state === "hibernated") {
          try {
            this.sandbox = (await this.client.wakeSandbox(this.sandbox.id)).sandbox;
            this.lastActivityMs = Date.now();
            return this.sandbox;
          } catch (err: unknown) {
            if (isNotFoundError(err)) {
              this.clearLocalState();
            } else {
              throw err;
            }
          }
        } else {
          this.lastActivityMs = Date.now();
          return this.sandbox;
        }
      }
    }

    const providers = this.config.providers ?? ["anthropic", "openai", "openrouter", "gemini"];
    const providerSecrets = providers.map((p) => OPENCODE_PROVIDER_SPECS[p]);
    const { networkPolicy, envVars } = buildWorkerSafeYoloPolicy({
      allowDomains: ["github.com", ...(this.config.allowDomains ?? [])],
      vaultSecrets: [...providerSecrets, ...(this.config.vaultSecrets ?? [])],
      budgets: this.config.budgets,
      approvals: this.config.approvals,
      networkPolicy: this.config.networkPolicy,
      envVars: this.config.envVars,
      maxLlmSpendUsd: this.config.maxLlmSpendUsd,
    });

    this.sandbox = await this.client.createSandbox({
      name,
      size: this.config.size ?? "small",
      region: this.config.region,
      template: this.config.template,
      from_snapshot: this.config.fromSnapshot,
      environment: this.config.environment,
      idle_hibernate_secs: this.config.idleHibernateSecs ?? 600,
      hard_ttl_secs: this.config.hardTtlSecs ?? 86400,
      env_vars: envVars,
      network_policy: networkPolicy,
      max_llm_spend_usd: this.config.maxLlmSpendUsd,
      volumes: this.config.volumes,
      vlan: this.config.vlan,
      rewind_buffer_size: this.config.rewindBufferSize ?? 8,
    });
    this.lastActivityMs = Date.now();
    return this.sandbox;
  }

  private async withAwakeWorkspace<T>(fn: (sbx: Sandbox) => Promise<T>): Promise<T> {
    const sbx = await this.openWorkspace();
    try {
      const res = await fn(sbx);
      this.lastActivityMs = Date.now();
      return res;
    } catch (err: unknown) {
      if (isNotFoundError(err)) {
        this.clearLocalState();
        throw err;
      }
      if (!isSandboxNotRunningError(err)) {
        throw err;
      }
      let fresh: Sandbox;
      try {
        fresh = await this.client.getSandbox(sbx.id);
      } catch (getErr: unknown) {
        if (isNotFoundError(getErr)) {
          this.clearLocalState();
        }
        throw getErr;
      }
      if (isTerminalSandboxState(fresh.state)) {
        this.clearLocalState();
        throw err;
      }
      this.sandbox = fresh;
      let ready: Sandbox;
      if (fresh.state === "hibernated") {
        ready = await this.openWorkspace();
      } else if (fresh.state === "running") {
        ready = fresh;
      } else {
        throw err;
      }
      const retryRes = await fn(ready);
      this.lastActivityMs = Date.now();
      return retryRes;
    }
  }

  /** Run a headless `opencode run` task inside the workspace (auto-waking if hibernated). */
  async runTask(
    prompt: string,
    opts: { model?: string; cwd?: string; timeoutSecs?: number } = {},
  ): Promise<ExecResponse> {
    const parts = ["opencode", "run"];
    if (opts.model) {
      parts.push("--model", shellQuote(opts.model));
    }
    parts.push(shellQuote(prompt));
    return this.withAwakeWorkspace((sbx) =>
      this.client.exec(sbx.id, {
        cmd: parts.join(" "),
        cwd: opts.cwd ?? this.config.workspaceDir ?? "/root/app",
        timeout_secs: opts.timeoutSecs ?? 300,
      }),
    );
  }

  /** Fork the warmed workspace into one live RAM+disk branch per model for side-by-side comparison. */
  async forkForModelComparison(branchNames: readonly string[]): Promise<Sandbox[]> {
    const sbx = await this.openWorkspace();
    const forks: Sandbox[] = [];
    for (const branchName of branchNames) {
      const forked = await this.client.forkSandbox(sbx.id, {
        name: branchName,
        mode: "live_ram_and_disk",
      });
      forks.push(forked);
    }
    return forks;
  }

  async wake(): Promise<WakeResponse | null> {
    if (!this.sandbox) return null;
    const res = await this.client.wakeSandbox(this.sandbox.id);
    this.sandbox = res.sandbox;
    this.lastActivityMs = Date.now();
    return res;
  }

  async hibernate(): Promise<HibernateResponse | null> {
    if (!this.sandbox || this.sandbox.state !== "running") return null;
    const res = await this.client.hibernateSandbox(this.sandbox.id);
    this.sandbox = res.sandbox;
    return res;
  }

  async destroy(): Promise<void> {
    if (this.pendingOpen) {
      await this.pendingOpen.catch(() => {});
    }
    const targetId = this.sandbox?.id;
    if (!targetId) {
      this.clearLocalState();
      return;
    }
    try {
      await this.client.destroySandbox(targetId);
    } catch (err: unknown) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    this.clearLocalState();
  }
}

export function createOpenCodeWorkspaceAdapter(
  config: OpenCodeWorkspaceConfig = {},
): OpenCodeWorkspaceAdapter {
  return new OpenCodeWorkspaceAdapter(config);
}
