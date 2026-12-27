import { and, eq, inArray, or, sql, type SQL } from "drizzle-orm";
import {
  agents,
  companies,
  escalationAuditLog,
  escalationHops,
  escalationOutboxEvents,
  escalationPolicies,
  issues,
  type Db,
} from "@paperclipai/db";
import {
  escalationPolicyDocumentSchema,
  type EscalationPolicyDocument,
  type EscalationPolicyMode,
} from "@paperclipai/shared";
import { HttpError, preconditionFailed, unprocessable } from "../errors.js";

const ACTIVE_AGENT_STATUSES = new Set(["idle", "active", "running"]);

export type EscalationPolicyRecord = EscalationPolicyDocument & {
  generation: number;
  materialized: boolean;
  updatedByUserId: string | null;
  updatedAt: Date | null;
};

export type EscalationAgentNode = {
  id: string;
  companyId: string;
  status: string;
  lifecycleState: string;
  reportsTo: string | null;
  role: string;
  pausedAt: Date | null;
  pauseReason: string | null;
  lifecycleHolds: string[];
  adapterAuthAvailable?: boolean;
  harnessVerifiedDigest?: string | null;
};

export function escalationError(
  status: number,
  code: string,
  message: string,
  details: Record<string, unknown> = {},
) {
  return new HttpError(status, message, { code, ...details });
}

export function isEligibleEscalationAgent(agent: EscalationAgentNode | null | undefined) {
  if (!agent) return false;
  if (!ACTIVE_AGENT_STATUSES.has(agent.status)) return false;
  if (agent.lifecycleState !== "ready") return false;
  if (agent.pausedAt || agent.pauseReason) return false;
  if (Array.isArray(agent.lifecycleHolds) && agent.lifecycleHolds.length > 0) return false;
  if (agent.adapterAuthAvailable !== true) return false;
  if (typeof agent.harnessVerifiedDigest !== "string" || agent.harnessVerifiedDigest.trim().length === 0) return false;
  return true;
}

export function computeNextManagerHop(
  agentId: string,
  policy: Pick<EscalationPolicyDocument, "mode" | "executiveAgentId" | "leadAgentIds">,
  agentRows: ReadonlyMap<string, EscalationAgentNode>,
):
  | { ok: true; nextHopAgentId: string | null; path: string[] }
  | { ok: false; code: "route_unavailable" | "human_route_forbidden" | "manager_route_required"; message: string } {
  const rows = agentRows;
  const leadIds = new Set(policy.leadAgentIds);
  const executive = policy.executiveAgentId;
  const start = rows.get(agentId);
  if (!start || !isEligibleEscalationAgent(start)) {
    return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
  }
  if (agentId === executive) {
    return { ok: true, nextHopAgentId: null, path: [agentId] };
  }
  const executiveNode = executive ? rows.get(executive) : undefined;
  const execEligible = Boolean(executive && executiveNode && executiveNode.companyId === start.companyId && isEligibleEscalationAgent(executiveNode));
  if (leadIds.has(start.id)) {
    if (!execEligible || start.reportsTo !== executive) {
      return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
    }
    return { ok: true, nextHopAgentId: executive, path: [agentId, executive!] };
  }
  if (!execEligible) {
    return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
  }
  const visited = new Set<string>([start.id]);
  const path: string[] = [start.id];
  let cursor: EscalationAgentNode = start;
  while (cursor.reportsTo) {
    const parent: EscalationAgentNode | undefined = rows.get(cursor.reportsTo);
    if (!parent || parent.companyId !== start.companyId || visited.has(parent.id)) {
      return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
    }
    if (!isEligibleEscalationAgent(parent)) {
      return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
    }
    visited.add(parent.id);
    path.push(parent.id);
    if (parent.id === executive) {
      // A non-lead must route through a configured lead before the executive.
      return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
    }
    if (leadIds.has(parent.id)) {
      return { ok: true, nextHopAgentId: parent.id, path };
    }
    cursor = parent;
  }
  return { ok: false, code: "route_unavailable", message: "Ask a company administrator to repair the escalation route." };
}

export function validateEscalationTopology(
  policy: EscalationPolicyDocument,
  agentRows: ReadonlyMap<string, EscalationAgentNode>,
  companyId: string,
): string[] {
  const errors: string[] = [];
  if (policy.leadAgentIds.length !== new Set(policy.leadAgentIds).size) {
    errors.push("leadAgentIds must be unique");
  }
  if (policy.executiveAgentId && policy.leadAgentIds.includes(policy.executiveAgentId)) {
    errors.push("leadAgentIds must exclude executiveAgentId");
  }
  if (policy.mode !== "legacy" && !policy.executiveAgentId) {
    errors.push("Enforced policy requires executiveAgentId");
  }
  if (policy.mode === "legacy" && policy.executiveAgentId !== null) {
    errors.push("Legacy policy requires executiveAgentId null");
  }
  if (policy.mode === "legacy" && policy.leadAgentIds.length > 0) {
    errors.push("Legacy policy requires leadAgentIds empty");
  }
  if (policy.executiveAgentId) {
    const exec = agentRows.get(policy.executiveAgentId);
    if (!exec || exec.companyId !== companyId || !isEligibleEscalationAgent(exec)) {
      errors.push("executiveAgentId must name an active eligible agent in this company");
    }
  }
  for (const leadId of policy.leadAgentIds) {
    const lead = agentRows.get(leadId);
    if (!lead || lead.companyId !== companyId || !isEligibleEscalationAgent(lead)) {
      errors.push("Each lead must name an active eligible agent in this company");
      continue;
    }
    if (lead.id === policy.executiveAgentId) continue;
    if (!policy.executiveAgentId || lead.reportsTo !== policy.executiveAgentId) {
      errors.push("Each lead must report directly to executiveAgentId");
    }
  }
  if (policy.mode === "enforce") {
    for (const agent of agentRows.values()) {
      if (agent.companyId !== companyId) continue;
      if (!isEligibleEscalationAgent(agent)) continue;
      if (agent.id === policy.executiveAgentId) continue;
      const hop = computeNextManagerHop(agent.id, policy, agentRows);
      if (!hop.ok) errors.push(`Agent ${agent.id} has no valid escalation route`);
    }
  }
  return errors;
}

export function escalationPolicyService(db: Db) {
  async function loadAgentRows(companyId: string, executor: Pick<Db, "select"> = db) {
    const rows = await executor
      .select({
        id: agents.id,
        companyId: agents.companyId,
        status: agents.status,
        lifecycleState: agents.lifecycleState,
        reportsTo: agents.reportsTo,
        role: agents.role,
        pausedAt: agents.pausedAt,
        pauseReason: agents.pauseReason,
        lifecycleHolds: agents.lifecycleHolds,
        harnessVerifiedDigest: agents.harnessVerifiedDigest,
        metadata: agents.metadata,
      })
      .from(agents)
      .where(eq(agents.companyId, companyId));
    return new Map<string, EscalationAgentNode>(
      rows.map((row) => {
        const meta = (row.metadata ?? {}) as Record<string, unknown>;
        const authState = meta.adapterAuthAvailable ?? meta.authAvailable;
        return [
          row.id,
          {
            id: row.id,
            companyId: row.companyId,
            status: row.status,
            lifecycleState: row.lifecycleState,
            reportsTo: row.reportsTo,
            role: row.role,
            pausedAt: row.pausedAt,
            pauseReason: row.pauseReason,
            lifecycleHolds: row.lifecycleHolds ?? [],
            adapterAuthAvailable: authState === true,
            harnessVerifiedDigest: row.harnessVerifiedDigest,
          },
        ];
      }),
    );
  }

  async function loadPolicyRow(companyId: string, executor: Pick<Db, "select"> = db) {
    return executor
      .select()
      .from(escalationPolicies)
      .where(eq(escalationPolicies.companyId, companyId))
      .then((rows) => rows[0] ?? null);
  }

  function toRecord(row: Awaited<ReturnType<typeof loadPolicyRow>>): EscalationPolicyRecord {
    if (!row) {
      return {
        version: 1,
        mode: "legacy",
        executiveAgentId: null,
        leadAgentIds: [],
        mineDefault: "participated",
        generation: 0,
        materialized: false,
        updatedByUserId: null,
        updatedAt: null,
      };
    }
    return {
      version: 1,
      mode: row.mode,
      executiveAgentId: row.executiveAgentId,
      leadAgentIds: row.leadAgentIds ?? [],
      mineDefault: row.mineDefault,
      generation: row.generation,
      materialized: true,
      updatedByUserId: row.updatedByUserId,
      updatedAt: row.updatedAt,
    };
  }

  async function get(companyId: string): Promise<EscalationPolicyRecord> {
    return toRecord(await loadPolicyRow(companyId));
  }

  async function getEffective(companyId: string, executor: Pick<Db, "select"> = db): Promise<EscalationPolicyRecord> {
    return toRecord(await loadPolicyRow(companyId, executor));
  }

  async function update(
    companyId: string,
    input: EscalationPolicyDocument,
    options: {
      expectedGeneration: number;
      updatedByUserId: string;
      onUpdated?: (tx: Parameters<Parameters<Db["transaction"]>[0]>[0]) => Promise<void>;
    },
  ): Promise<EscalationPolicyRecord> {
    const parsed = escalationPolicyDocumentSchema.strict().parse(input);
    return db.transaction(async (tx) => {
      // Serialize writers per company so generation checks and topology validation
      // observe one consistent policy snapshot.
      await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${companyId}, 0))`);
      const existing = await loadPolicyRow(companyId, tx);
      const currentGeneration = existing?.generation ?? 0;
      if (currentGeneration !== options.expectedGeneration) {
        throw preconditionFailed("If-Match does not match the current escalation policy generation", {
          code: "stale_escalation_policy",
          currentGeneration,
        });
      }
      const agentRows = await loadAgentRows(companyId, tx);
      const topologyErrors = validateEscalationTopology(parsed, agentRows, companyId);
      if (topologyErrors.length > 0) {
        const unevictable = topologyErrors.some((error) => error.includes("must name") || error.includes("must report") || error.includes("no valid escalation route") || error.includes("Enforced policy"));
        throw escalationError(
          parsed.mode === "enforce" || (parsed.mode === "observe" && unevictable) ? 422 : 400,
          parsed.mode === "enforce" ? "invalid_topology" : "escalation_policy_invalid",
          topologyErrors.join("; "),
          { errors: topologyErrors },
        );
      }
      if (parsed.mode === "enforce") {
        const ready = await checkEnforcementReadiness(companyId, tx, parsed, agentRows);
        if (!ready.ok) {
          throw unprocessable("Escalation policy is not ready for enforcement", {
            code: "escalation_readiness_incomplete",
            blockers: ready.blockers,
          });
        }
      }
      const nextGeneration = currentGeneration + 1;
      const now = new Date();
      const values = {
        mode: parsed.mode,
        executiveAgentId: parsed.executiveAgentId,
        leadAgentIds: parsed.leadAgentIds,
        mineDefault: parsed.mineDefault,
        generation: nextGeneration,
        updatedByUserId: options.updatedByUserId,
        updatedAt: now,
      };
      const [row] = existing
        ? await tx
            .update(escalationPolicies)
            .set(values)
            .where(
              and(
                eq(escalationPolicies.companyId, companyId),
                eq(escalationPolicies.generation, options.expectedGeneration),
              ),
            )
            .returning()
        : await tx
            .insert(escalationPolicies)
            .values({ companyId, ...values })
            .returning();
      if (!row) {
        throw preconditionFailed("If-Match does not match the current escalation policy generation", {
          code: "stale_escalation_policy",
        });
      }
      await tx.insert(escalationAuditLog).values({
        companyId,
        actorType: "user",
        actorId: options.updatedByUserId,
        action: "escalation_policy_updated",
        reason: `mode:${parsed.mode}`,
        policyGeneration: nextGeneration,
        details: {
          previousMode: existing?.mode ?? "legacy",
          mode: parsed.mode,
          executiveAgentId: parsed.executiveAgentId,
          leadCount: parsed.leadAgentIds.length,
          mineDefault: parsed.mineDefault,
        },
      });
      // Invalidate pending hops on topology or generation change without widening audiences.
      await tx
        .update(escalationHops)
        .set({ status: "stale", updatedAt: now })
        .where(and(eq(escalationHops.companyId, companyId), eq(escalationHops.status, "pending")));
      await options.onUpdated?.(tx);
      return toRecord(row);
    });
  }

  async function checkEnforcementReadiness(
    companyId: string,
    executor: Pick<Db, "select"> = db,
    candidate?: EscalationPolicyDocument,
    preloadedAgents?: ReadonlyMap<string, EscalationAgentNode>,
  ) {
    const blockers: string[] = [];
    const agentRows = preloadedAgents ?? await loadAgentRows(companyId, executor);
    const record = candidate ?? await getEffective(companyId, executor);
    for (const agent of agentRows.values()) {
      if (agent.companyId !== companyId) continue;
      if (!isEligibleEscalationAgent(agent)) continue;
      if (agent.id === record.executiveAgentId) continue;
      const hop = computeNextManagerHop(agent.id, record, agentRows);
      if (!hop.ok) blockers.push(`${agent.id}:${hop.code}`);
    }
    return { ok: blockers.length === 0, blockers };
  }

  async function nextHopFor(companyId: string, agentId: string) {
    const record = await getEffective(companyId);
    if (record.mode !== "enforce") {
      return { ok: false as const, code: "manager_route_required" as const, message: "Use the designated next manager and designated_manager policy." };
    }
    const agentRows = await loadAgentRows(companyId);
    const hop = computeNextManagerHop(agentId, record, agentRows);
    return hop;
  }

  async function repairQueue(companyId: string, readCondition?: SQL<boolean>) {
    const conditions = [
      eq(escalationHops.companyId, companyId),
      or(eq(escalationHops.status, "stale")),
    ];
    if (readCondition) conditions.push(readCondition);
    const rows = await db
      .select({
        hopId: escalationHops.id,
        issueId: escalationHops.issueId,
        status: escalationHops.status,
        addresseeAgentId: escalationHops.addresseeAgentId,
        policyGeneration: escalationHops.policyGeneration,
        createdAt: escalationHops.createdAt,
        identifier: issues.identifier,
      })
      .from(escalationHops)
      .innerJoin(issues, eq(issues.id, escalationHops.issueId))
      .where(and(...conditions));
    return rows.map((row) => ({
      hopId: row.hopId,
      issueId: row.issueId,
      issueIdentifier: row.identifier,
      failureCode: "stale_escalation_route",
      addresseeAgentId: row.addresseeAgentId,
      policyGeneration: row.policyGeneration,
      ageMs: Math.max(0, Date.now() - row.createdAt.getTime()),
    }));
  }

  async function logAudit(input: {
    companyId: string;
    issueId?: string | null;
    hopId?: string | null;
    actorType: string;
    actorId?: string | null;
    action: string;
    reason?: string | null;
    details?: Record<string, unknown>;
    policyGeneration?: number | null;
  }, executor: Pick<Db, "insert"> = db) {
    await executor.insert(escalationAuditLog).values({
      companyId: input.companyId,
      issueId: input.issueId ?? null,
      hopId: input.hopId ?? null,
      actorType: input.actorType,
      actorId: input.actorId ?? null,
      action: input.action,
      reason: input.reason ?? null,
      details: input.details ?? {},
      policyGeneration: input.policyGeneration ?? null,
    });
  }

  async function enqueueOutbox(input: {
    companyId: string;
    issueId: string;
    hopId: string;
    eventType: string;
    dedupeKey: string;
    payload: Record<string, unknown>;
  }, executor: Pick<Db, "insert"> = db) {
    const [row] = await executor
      .insert(escalationOutboxEvents)
      .values({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: input.hopId,
        eventType: input.eventType,
        dedupeKey: input.dedupeKey,
        payload: input.payload,
      })
      .onConflictDoNothing({ target: escalationOutboxEvents.dedupeKey })
      .returning();
    return row ?? null;
  }

  return {
    get,
    getEffective,
    update,
    checkEnforcementReadiness,
    nextHopFor,
    repairQueue,
    logAudit,
    enqueueOutbox,
    loadAgentRows,
  };
}

export async function loadCompanyAgents(db: Db, companyId: string) {
  return escalationPolicyService(db).loadAgentRows(companyId);
}

export function escalationModeRequiresExecutive(mode: EscalationPolicyMode) {
  return mode === "enforce";
}
