import { createHash } from "node:crypto";
import { and, eq, inArray, sql } from "drizzle-orm";
import {
  agents,
  escalationHops,
  escalationOutboxEvents,
  issueThreadInteractions,
  issues,
  type Db,
} from "@paperclipai/db";
import {
  createIssueThreadInteractionSchema,
  managerDecisionSchema,
  managerReviewCreateSchema,
  type EscalationPolicyDocument,
  type ManagerDecisionInput,
  type ManagerReviewCreateInput,
} from "@paperclipai/shared";
import { heartbeatService } from "./heartbeat.js";
import {
  computeNextManagerHop,
  escalationError,
  escalationPolicyService,
  isEligibleEscalationAgent,
} from "./escalation-policy.js";
import { issueThreadInteractionService } from "./issue-thread-interactions.js";

type HopRow = typeof escalationHops.$inferSelect;

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stableJson(item)}`).join(",")}}`;
}

function fingerprint(value: unknown) {
  return createHash("sha256").update(stableJson(value)).digest("hex");
}

function isProtectedDowngrade(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const payload = record.payload && typeof record.payload === "object" && !Array.isArray(record.payload)
    ? record.payload as Record<string, unknown>
    : {};
  if (record.kind === "connection_intent") return true;
  if (record.kind === "request_confirmation") {
    return payload.toolAction !== undefined
      || payload.secretProposal !== undefined
      || payload.projectGitAuthorization !== undefined
      || payload.qualityReview !== undefined;
  }
  return false;
}

function decisionReceipt(hop: HopRow) {
  return {
    id: hop.id,
    status: hop.status === "pending" ? "pending" : hop.status,
    successorId: hop.status === "forwarded" || hop.status === "presented"
      ? hop.successorId ?? hop.successorInteractionId ?? null
      : null,
    version: hop.version,
  };
}

async function issueWorkAuthorIds(db: Db, issueId: string) {
  const [issue] = await db
    .select({
      createdByAgentId: issues.createdByAgentId,
      assigneeAgentId: issues.assigneeAgentId,
      executionRunId: issues.executionRunId,
    })
    .from(issues)
    .where(eq(issues.id, issueId));
  const authors = new Set<string>();
  if (issue?.createdByAgentId) authors.add(issue.createdByAgentId);
  if (issue?.executionRunId) {
    // Execution agent is resolved from the run in callers that have it. Keep
    // the persisted creator evidence; missing evidence blocks conflict routes.
  }
  return [...authors];
}

export function escalationRoutingService(db: Db, options: { wakeup?: (agentId: string, opts: Record<string, unknown>) => Promise<unknown> } = {}) {
  const policyService = escalationPolicyService(db);
  const wakeup = options.wakeup ?? ((agentId, wakeOpts) => heartbeatService(db).wakeup(agentId, wakeOpts as never));

  async function deliverOutboxEvent(eventId: string) {
    const [event] = await db
      .select()
      .from(escalationOutboxEvents)
      .where(eq(escalationOutboxEvents.id, eventId));
    if (!event || event.status === "delivered") return { delivered: false, alreadyDelivered: true };
    const payload = event.payload as Record<string, unknown>;
    const wakeAgentId = typeof payload.wakeAgentId === "string" ? payload.wakeAgentId : null;
    if (!wakeAgentId) {
      await db.update(escalationOutboxEvents).set({ status: "failed", attempts: event.attempts + 1 }).where(eq(escalationOutboxEvents.id, eventId));
      return { delivered: false, alreadyDelivered: false };
    }
    try {
      await wakeup(wakeAgentId, {
        source: "escalation",
        reason: event.eventType,
        payload: {
          eventId: event.id,
          eventType: event.eventType,
          issueId: event.issueId,
          hopId: event.hopId,
        },
        contextSnapshot: { issueId: event.issueId },
      });
      await db
        .update(escalationOutboxEvents)
        .set({ status: "delivered", deliveredAt: new Date(), attempts: event.attempts + 1 })
        .where(and(eq(escalationOutboxEvents.id, eventId), eq(escalationOutboxEvents.status, "pending")));
      return { delivered: true, alreadyDelivered: false };
    } catch {
      await db
        .update(escalationOutboxEvents)
        .set({ status: "pending", attempts: event.attempts + 1 })
        .where(eq(escalationOutboxEvents.id, eventId));
      return { delivered: false, alreadyDelivered: false };
    }
  }

  async function processPendingOutbox(companyId: string) {
    const rows = await db
      .select({ id: escalationOutboxEvents.id })
      .from(escalationOutboxEvents)
      .where(and(eq(escalationOutboxEvents.companyId, companyId), eq(escalationOutboxEvents.status, "pending")));
    const results = [];
    for (const row of rows) results.push(await deliverOutboxEvent(row.id));
    return results;
  }

  async function auditDenial(input: {
    companyId: string;
    issueId?: string | null;
    hopId?: string | null;
    actorType: string;
    actorId?: string | null;
    action: string;
    reason: string;
    policyGeneration?: number | null;
    details?: Record<string, unknown>;
  }) {
    await policyService.logAudit(input).catch(() => undefined);
  }

  async function createManagerReview(input: {
    companyId: string;
    issueId: string;
    actorAgentId: string | null;
    actorRunId?: string | null;
    body: unknown;
  }) {
    let parsed: ManagerReviewCreateInput;
    try {
      parsed = managerReviewCreateSchema.strict().parse(input.body);
    } catch {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: input.actorAgentId ? "agent" : "unknown",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "invalid_interaction",
      });
      throw escalationError(400, "invalid_interaction", "Supply one valid interaction kind and at most one addressee.");
    }
    if (!input.actorAgentId) {
      throw escalationError(403, "human_route_forbidden", "Send a manager_review to your department lead or executive.");
    }
    const policy = await policyService.getEffective(input.companyId);
    if (policy.mode !== "enforce") {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "manager_route_required",
        policyGeneration: policy.generation,
      });
      throw escalationError(403, "manager_route_required", "Use the designated next manager and designated_manager policy.");
    }
    const agentRows = await policyService.loadAgentRows(input.companyId);
    const actorNode = agentRows.get(input.actorAgentId);
    if (!isEligibleEscalationAgent(actorNode)) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "route_unavailable",
        policyGeneration: policy.generation,
      });
      throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
    }
    const hop = computeNextManagerHop(input.actorAgentId, policy, agentRows);
    if (!hop.ok) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: hop.code,
        policyGeneration: policy.generation,
      });
      throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
    }
    if (hop.nextHopAgentId === null) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "human_route_forbidden",
        policyGeneration: policy.generation,
      });
      throw escalationError(403, "human_route_forbidden", "Send a manager_review to your department lead or executive.");
    }
    if (parsed.addresseeAgentId !== hop.nextHopAgentId) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "manager_route_required",
        policyGeneration: policy.generation,
      });
      throw escalationError(403, "manager_route_required", "Use the designated next manager and designated_manager policy.");
    }
    const [issue] = await db
      .select({
        id: issues.id,
        companyId: issues.companyId,
        assigneeAgentId: issues.assigneeAgentId,
        createdByAgentId: issues.createdByAgentId,
        executionState: issues.executionState,
        workspaceBindingRevision: issues.workspaceBindingRevision,
      })
      .from(issues)
      .where(and(eq(issues.id, input.issueId), eq(issues.companyId, input.companyId)));
    if (!issue) throw escalationError(404, "issue_not_found", "Issue not found");
    const expectedTarget = (() => {
      const state = issue.executionState && typeof issue.executionState === "object"
        ? issue.executionState as Record<string, unknown>
        : {};
      const value = state.targetRevisionId ?? state.artifactRevisionId;
      return typeof value === "string" && value.length > 0 ? value : null;
    })();
    if (parsed.payload.targetRevisionId && expectedTarget && parsed.payload.targetRevisionId !== expectedTarget) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "stale_review",
        policyGeneration: policy.generation,
      });
      throw escalationError(409, "stale_review", "Reload the current review and target revision.");
    }
    const workAuthorIds = await issueWorkAuthorIds(db, input.issueId);
    if (workAuthorIds.includes(parsed.addresseeAgentId)) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "route_unavailable",
        policyGeneration: policy.generation,
      });
      throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
    }
    const requestFingerprint = fingerprint(parsed);
    const routeSnapshot = {
      policyGeneration: policy.generation,
      mode: policy.mode,
      executiveAgentId: policy.executiveAgentId,
      leadAgentIds: policy.leadAgentIds,
      computedPath: hop.path,
    };

    try {
      const result = await db.transaction(async (tx) => {
        const existing = await tx
          .select()
          .from(escalationHops)
          .where(and(
            eq(escalationHops.companyId, input.companyId),
            eq(escalationHops.issueId, input.issueId),
            eq(escalationHops.originSenderAgentId, input.actorAgentId!),
            eq(escalationHops.idempotencyKey, parsed.idempotencyKey),
          ));
        if (existing[0]) {
          if (existing[0].requestFingerprint !== requestFingerprint) {
            throw escalationError(409, "key_conflict", "Use a new key for a different request.");
          }
          return { hop: existing[0], replayed: true, outboxId: null as string | null };
        }
        const [inserted] = await tx
          .insert(escalationHops)
          .values({
            companyId: input.companyId,
            issueId: input.issueId,
            version: 1,
            purpose: parsed.payload.purpose,
            prompt: parsed.payload.prompt,
            targetRevisionId: parsed.payload.targetRevisionId ?? null,
            originalCreatorAgentId: input.actorAgentId!,
            originSenderAgentId: input.actorAgentId!,
            senderAgentId: input.actorAgentId!,
            addresseeAgentId: hop.nextHopAgentId!,
            policyGeneration: policy.generation,
            routeSnapshot,
            workAuthorAgentIds: workAuthorIds,
            idempotencyKey: parsed.idempotencyKey,
            requestFingerprint,
          })
          .returning();
        const outbox = await policyService.enqueueOutbox({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: inserted!.id,
          eventType: "manager_review_requested",
          dedupeKey: `${inserted!.id}:requested:${hop.nextHopAgentId}`,
          payload: {
            wakeAgentId: hop.nextHopAgentId,
            hopId: inserted!.id,
            issueId: input.issueId,
            purpose: parsed.payload.purpose,
          },
        }, tx);
        if (outbox) {
          await tx
            .update(escalationHops)
            .set({ outboxEventId: outbox.id })
            .where(eq(escalationHops.id, inserted!.id));
        }
        await policyService.logAudit({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: inserted!.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: "manager_review_requested",
          policyGeneration: policy.generation,
          details: {
            purpose: parsed.payload.purpose,
            addresseeAgentId: hop.nextHopAgentId,
            originAgentId: input.actorAgentId,
            routeSnapshot,
          },
        }, tx);
        return { hop: inserted!, replayed: false, outboxId: outbox?.id ?? null };
      });
      if (result.outboxId) await deliverOutboxEvent(result.outboxId);
      const latest = await db.select().from(escalationHops).where(eq(escalationHops.id, result.hop.id)).then((rows) => rows[0]!);
      return {
        status: 201,
        body: {
          id: latest.id,
          status: latest.status,
          addresseeAgentId: latest.addresseeAgentId,
          version: latest.version,
        },
        replayed: result.replayed,
      };
    } catch (error) {
      if (error instanceof Error && "status" in error) throw error;
      // Unique request key race: replay or conflict.
      const [existing] = await db
        .select()
        .from(escalationHops)
        .where(and(
          eq(escalationHops.companyId, input.companyId),
          eq(escalationHops.issueId, input.issueId),
          eq(escalationHops.originSenderAgentId, input.actorAgentId!),
          eq(escalationHops.idempotencyKey, parsed.idempotencyKey),
        ));
      if (existing) {
        if (existing.requestFingerprint !== requestFingerprint) {
          throw escalationError(409, "key_conflict", "Use a new key for a different request.");
        }
        return {
          status: 201,
          body: { id: existing.id, status: existing.status, addresseeAgentId: existing.addresseeAgentId, version: existing.version },
          replayed: true,
        };
      }
      throw error;
    }
  }

  async function stageProtectedReferral(input: {
    companyId: string;
    issueId: string;
    creatorAgentId: string;
    actorRunId?: string | null;
    prompt: string;
    targetRevisionId?: string;
    idempotencyKey: string;
    nativeReference: Record<string, unknown>;
  }) {
    const policy = await policyService.getEffective(input.companyId);
    if (policy.mode !== "enforce") {
      throw escalationError(403, "manager_route_required", "Use the designated next manager and designated_manager policy.");
    }
    const operationId = typeof input.nativeReference.operationId === "string" ? input.nativeReference.operationId : null;
    if (!operationId) {
      throw escalationError(400, "invalid_interaction", "Native staging requires an operationId.");
    }
    const agentRows = await policyService.loadAgentRows(input.companyId);
    const hop = computeNextManagerHop(input.creatorAgentId, policy, agentRows);
    if (!hop.ok || hop.nextHopAgentId === null) {
      throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
    }
    const nextHopAgentId: string = hop.nextHopAgentId;
    return db.transaction(async (tx) => {
      const existingOperation = await tx
        .select()
        .from(escalationHops)
        .where(and(
          eq(escalationHops.companyId, input.companyId),
          sql`${escalationHops.nativeReference} ->> 'operationId' = ${operationId}`,
          inArray(escalationHops.status, ["pending", "answered", "returned", "forwarded", "presented"]),
        ));
      if (existingOperation[0]) {
        return { hop: existingOperation[0], replayed: true };
      }
      const workAuthorIds = await issueWorkAuthorIds(db, input.issueId);
      if (workAuthorIds.includes(nextHopAgentId)) {
        throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
      }
      const bodyForFingerprint = {
        kind: "manager_review",
        resolverPolicy: "designated_manager",
        addresseeAgentId: nextHopAgentId,
        idempotencyKey: input.idempotencyKey,
        continuationPolicy: "wake_assignee",
        payload: {
          version: 1,
          purpose: "human_referral",
          prompt: input.prompt,
          ...(input.targetRevisionId ? { targetRevisionId: input.targetRevisionId } : {}),
        },
      };
      const hopInsert: typeof escalationHops.$inferInsert = {
          companyId: input.companyId,
          issueId: input.issueId,
          version: 1,
          purpose: "human_referral",
          prompt: input.prompt,
          targetRevisionId: input.targetRevisionId ?? null,
          originalCreatorAgentId: input.creatorAgentId,
          originSenderAgentId: input.creatorAgentId,
          senderAgentId: input.creatorAgentId,
          addresseeAgentId: nextHopAgentId,
          policyGeneration: policy.generation,
          routeSnapshot: {
            policyGeneration: policy.generation,
            mode: policy.mode,
            executiveAgentId: policy.executiveAgentId,
            leadAgentIds: policy.leadAgentIds,
            computedPath: hop.path,
          },
          workAuthorAgentIds: workAuthorIds,
          nativeReference: input.nativeReference,
          idempotencyKey: input.idempotencyKey,
          requestFingerprint: fingerprint(bodyForFingerprint),
      };
      const [inserted] = await tx
        .insert(escalationHops)
        .values(hopInsert)
        .returning();
      const outbox = await policyService.enqueueOutbox({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: inserted!.id,
        eventType: "manager_review_requested",
        dedupeKey: `${inserted!.id}:requested:${nextHopAgentId}`,
        payload: { wakeAgentId: nextHopAgentId, hopId: inserted!.id, issueId: input.issueId, purpose: "human_referral" },
      }, tx);
      if (outbox) await tx.update(escalationHops).set({ outboxEventId: outbox.id }).where(eq(escalationHops.id, inserted!.id));
      await policyService.logAudit({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: inserted!.id,
        actorType: "system",
        actorId: "native-staging",
        action: "protected_referral_staged",
        policyGeneration: policy.generation,
        details: { operationId, nativeType: input.nativeReference.type ?? null, hiddenFields: true },
      }, tx);
      return { hop: inserted!, replayed: false, outboxId: outbox?.id ?? null };
    }).then(async (result) => {
      if ("outboxId" in result && result.outboxId) await deliverOutboxEvent(result.outboxId);
      return result;
    });
  }

  async function decide(input: {
    companyId: string;
    issueId: string;
    hopId: string;
    actorAgentId: string | null;
    actorRunId?: string | null;
    body: unknown;
    actorSource?: string | null;
  }) {
    const [rawHop] = await db
      .select()
      .from(escalationHops)
      .where(and(
        eq(escalationHops.id, input.hopId),
        eq(escalationHops.issueId, input.issueId),
        eq(escalationHops.companyId, input.companyId),
      ));
    if (!rawHop) throw escalationError(404, "interaction_not_found", "Manager review not found");
    if (!input.actorAgentId || input.actorAgentId !== rawHop.addresseeAgentId) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: rawHop.id,
        actorType: input.actorAgentId ? "agent" : "unknown",
        actorId: input.actorAgentId,
        action: "manager_decision_denied",
        reason: "resolver_forbidden",
      });
      throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
    }
    if (!input.actorRunId?.trim()) {
      throw escalationError(422, "interaction_run_attribution_required", "A valid authenticated agent run is required to resolve this issue-thread interaction");
    }
    const actorAgentId: string = input.actorAgentId;
    let parsed: ManagerDecisionInput;
    try {
      parsed = managerDecisionSchema.parse(input.body);
    } catch {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: rawHop.id,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_decision_denied",
        reason: "invalid_interaction",
      });
      throw escalationError(400, "invalid_interaction", "Supply one valid interaction kind and at most one addressee.");
    }
    const decisionFingerprint = fingerprint(parsed);
    const policy = await policyService.getEffective(input.companyId);
    const agentRows = await policyService.loadAgentRows(input.companyId);
    const actorNode = agentRows.get(input.actorAgentId);
    if (!isEligibleEscalationAgent(actorNode)) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: rawHop.id,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_decision_denied",
        reason: "resolver_forbidden",
        policyGeneration: policy.generation,
      });
      throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
    }
    if (policy.mode !== "enforce") {
      throw escalationError(403, "manager_route_required", "Use the designated next manager and designated_manager policy.");
    }
    // Actor access check already passed. Replay identical committed request before state checks.
    if (rawHop.decisionKey && rawHop.decisionKey === parsed.idempotencyKey) {
      if (rawHop.decisionFingerprint !== decisionFingerprint) {
        throw escalationError(409, "key_conflict", "Use a new key for a different request.");
      }
      return { status: 200, body: decisionReceipt(rawHop), replayed: true, outboxId: null as string | null };
    }
    if (parsed.decision === "present" && parsed.presentation === "ordinary" && parsed.humanRequest !== undefined) {
      if (isProtectedDowngrade(parsed.humanRequest)) {
        await auditDenial({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: rawHop.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: "manager_decision_denied",
          reason: "protected_gate_required",
          policyGeneration: policy.generation,
        });
        throw escalationError(403, "protected_gate_required", "Use the original human approval workflow.");
      }
      try {
        createIssueThreadInteractionSchema.parse(parsed.humanRequest);
      } catch {
        await auditDenial({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: rawHop.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: "manager_decision_denied",
          reason: "invalid_interaction",
          policyGeneration: policy.generation,
        });
        throw escalationError(400, "invalid_interaction", "Supply one valid interaction kind and at most one addressee.");
      }
    }
    if (rawHop.status !== "pending") {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: rawHop.id,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_decision_denied",
        reason: "stale_review",
        policyGeneration: policy.generation,
      });
      throw escalationError(409, "stale_review", "Reload the current review and target revision.");
    }
    if (rawHop.policyGeneration !== policy.generation) {
      await db.update(escalationHops).set({ status: "stale", updatedAt: new Date() }).where(eq(escalationHops.id, rawHop.id));
      throw escalationError(409, "stale_review", "Reload the current review and target revision.");
    }
    const routeCheck = computeNextManagerHop(rawHop.senderAgentId, policy, agentRows);
    if (!routeCheck.ok || routeCheck.nextHopAgentId !== rawHop.addresseeAgentId) {
      await db.update(escalationHops).set({ status: "stale", updatedAt: new Date() }).where(eq(escalationHops.id, rawHop.id));
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: rawHop.id,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_decision_denied",
        reason: "stale_review",
        policyGeneration: policy.generation,
      });
      throw escalationError(409, "stale_review", "Reload the current review and target revision.");
    }
    if (parsed.version !== rawHop.version) {
      throw escalationError(409, "stale_review", "Reload the current review and target revision.");
    }
    if (
      input.actorAgentId === rawHop.originalCreatorAgentId
      || input.actorAgentId === rawHop.senderAgentId
      || rawHop.workAuthorAgentIds.includes(input.actorAgentId)
    ) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: rawHop.id,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_decision_denied",
        reason: "resolver_forbidden",
        policyGeneration: policy.generation,
      });
      throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
    }
    const isLead = policy.leadAgentIds.includes(input.actorAgentId);
    const isExecutive = policy.executiveAgentId === input.actorAgentId;
    if (parsed.decision === "answer" && rawHop.purpose !== "advice") {
      throw escalationError(409, "stale_review", "Reload the current review and target revision.");
    }
    if (parsed.decision === "forward" && !isLead) {
      throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
    }
    if (parsed.decision === "present") {
      if (!isExecutive || rawHop.purpose !== "human_referral") {
        if (!isExecutive) {
          await auditDenial({
            companyId: input.companyId,
            issueId: input.issueId,
            hopId: rawHop.id,
            actorType: "agent",
            actorId: input.actorAgentId,
            action: "manager_decision_denied",
            reason: "resolver_forbidden",
            policyGeneration: policy.generation,
          });
          throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
        }
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      if (parsed.presentation === "native" && !rawHop.nativeReference) {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      if (parsed.presentation === "ordinary") {
        const req = parsed.humanRequest as Record<string, unknown>;
        if (req.kind === "ask_user_questions" && req.resolverPolicy !== undefined) {
          if (req.resolverPolicy === "human_only" || req.resolverPolicy === "board_only") {
            throw escalationError(400, "invalid_interaction", "Supply one valid interaction kind and at most one addressee.");
          }
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
        if (req.kind === "request_confirmation" && !(req.resolverPolicy === "human_only" || req.resolverPolicy === "board_only")) {
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
        if (req.addresseeAgentId) {
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
        if (typeof req.addresseeUserId !== "string" || !req.addresseeUserId.trim()) {
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
        if (rawHop.targetRevisionId) {
          const payload = req.payload as Record<string, unknown> | undefined;
          const target = payload && typeof payload === "object" ? payload.target as Record<string, unknown> | undefined : undefined;
          const boundRevision = typeof target?.revisionId === "string"
            ? target.revisionId
            : typeof target?.key === "string" ? target.key : null;
          if (boundRevision && boundRevision !== rawHop.targetRevisionId) {
            throw escalationError(409, "stale_review", "Reload the current review and target revision.");
          }
        }
      }
    }

    const outcome = await db.transaction(async (tx) => {
      const locked = await tx
        .select()
        .from(escalationHops)
        .where(eq(escalationHops.id, rawHop.id))
        .for("update")
        .then((rows) => rows[0]);
      if (!locked) throw escalationError(404, "interaction_not_found", "Manager review not found");
      if (locked.decisionKey && locked.decisionKey === parsed.idempotencyKey) {
        if (locked.decisionFingerprint !== decisionFingerprint) {
          throw escalationError(409, "key_conflict", "Use a new key for a different request.");
        }
        return { hop: locked, outboxId: null as string | null, replay: true };
      }
      if (locked.status !== "pending" || locked.version !== parsed.version) {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      const now = new Date();
      if (parsed.decision === "answer" || parsed.decision === "return") {
        const nextStatus = parsed.decision === "answer" ? "answered" : "returned";
        const [updated] = await tx
          .update(escalationHops)
          .set({
            status: nextStatus,
            version: locked.version + 1,
            decisionKey: parsed.idempotencyKey,
            decisionFingerprint,
            decisionNote: parsed.note,
            resolvedByAgentId: input.actorAgentId,
            resolvedAt: now,
            updatedAt: now,
          })
          .where(eq(escalationHops.id, locked.id))
          .returning();
        let wakeAgentId = rawHop.originSenderAgentId;
        const [issue] = await tx.select({ assigneeAgentId: issues.assigneeAgentId }).from(issues).where(eq(issues.id, input.issueId));
        if (issue?.assigneeAgentId) wakeAgentId = issue.assigneeAgentId;
        const outbox = await policyService.enqueueOutbox({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          eventType: parsed.decision === "answer" ? "manager_review_answered" : "manager_review_returned",
          dedupeKey: `${locked.id}:${nextStatus}:${wakeAgentId}`,
          payload: { wakeAgentId, hopId: locked.id, issueId: input.issueId, status: nextStatus, actorAgentId: input.actorAgentId, note: parsed.note },
        }, tx);
        await policyService.logAudit({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: `${nextStatus}_by_manager`,
          policyGeneration: policy.generation,
          details: { transition: `pending->${nextStatus}`, version: updated!.version, note: parsed.note },
        }, tx);
        return { hop: updated!, outboxId: outbox?.id ?? null, replay: false };
      }
      if (parsed.decision === "forward") {
        const executive = policy.executiveAgentId;
        if (!executive) throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
        if (rawHop.workAuthorAgentIds.includes(executive) || executive === rawHop.originalCreatorAgentId) {
          await policyService.logAudit({
            companyId: input.companyId,
            issueId: input.issueId,
            hopId: locked.id,
            actorType: "agent",
            actorId: input.actorAgentId,
            action: "manager_decision_denied",
            reason: "route_unavailable",
            policyGeneration: policy.generation,
            details: { reason: "work_author_conflict" },
          }, tx);
          throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
        }
        const [updated] = await tx
          .update(escalationHops)
          .set({
            status: "forwarded",
            version: locked.version + 1,
            decisionKey: parsed.idempotencyKey,
            decisionFingerprint,
            decisionNote: parsed.note,
            resolvedByAgentId: input.actorAgentId,
            resolvedAt: now,
            updatedAt: now,
          })
          .where(eq(escalationHops.id, locked.id))
          .returning();
        const successorInsert: typeof escalationHops.$inferInsert = {
            companyId: input.companyId,
            issueId: input.issueId,
            version: 1,
            purpose: locked.purpose,
            prompt: locked.prompt,
            targetRevisionId: locked.targetRevisionId,
            originalCreatorAgentId: locked.originalCreatorAgentId,
            originSenderAgentId: locked.originSenderAgentId,
            senderAgentId: actorAgentId,
            addresseeAgentId: executive,
            predecessorId: locked.id,
            policyGeneration: policy.generation,
            routeSnapshot: {
              ...(locked.routeSnapshot as Record<string, unknown>),
              policyGeneration: policy.generation,
              computedPath: [...routeCheck.path, executive].filter((value, index, all) => all.indexOf(value) === index),
            },
            workAuthorAgentIds: [...new Set([...locked.workAuthorAgentIds, actorAgentId])],
            nativeReference: locked.nativeReference,
            requestFingerprint: fingerprint({
              predecessorId: locked.id,
              origin: locked.originalCreatorAgentId,
              purpose: locked.purpose,
              targetRevisionId: locked.targetRevisionId,
            }),
        };
        const [successor] = await tx
          .insert(escalationHops)
          .values(successorInsert)
          .returning();
        await tx
          .update(escalationHops)
          .set({ successorId: successor!.id, updatedAt: now })
          .where(eq(escalationHops.id, locked.id));
        const outbox = await policyService.enqueueOutbox({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: successor!.id,
          eventType: "manager_review_forwarded",
          dedupeKey: `${successor!.id}:requested:${executive}`,
          payload: { wakeAgentId: executive, hopId: successor!.id, predecessorId: locked.id, issueId: input.issueId, purpose: locked.purpose },
        }, tx);
        if (outbox) await tx.update(escalationHops).set({ outboxEventId: outbox.id }).where(eq(escalationHops.id, successor!.id));
        await policyService.logAudit({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: "manager_review_forwarded",
          policyGeneration: policy.generation,
          details: {
            transition: "pending->forwarded",
            version: updated!.version,
            successorId: successor!.id,
            originAgentId: locked.originalCreatorAgentId,
            senderAgentId: actorAgentId,
            addresseeAgentId: executive,
            note: parsed.note,
          },
        }, tx);
        return { hop: { ...updated!, successorId: successor!.id }, outboxId: outbox?.id ?? null, replay: false };
      }

      // present
      if (parsed.presentation === "native") {
        const [updated] = await tx
          .update(escalationHops)
          .set({
            status: "presented",
            presentation: "native",
            version: locked.version + 1,
            decisionKey: parsed.idempotencyKey,
            decisionFingerprint,
            decisionNote: parsed.note,
            resolvedByAgentId: input.actorAgentId,
            resolvedAt: now,
            presenting: false,
            successorInteractionId: typeof (locked.nativeReference as Record<string, unknown> | null)?.interactionId === "string"
              ? (locked.nativeReference as Record<string, unknown>).interactionId as string
              : null,
            updatedAt: now,
          })
          .where(eq(escalationHops.id, locked.id))
          .returning();
        await policyService.logAudit({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: "manager_referral_presented_native",
          policyGeneration: policy.generation,
          details: {
            transition: "pending->presented",
            presentation: "native",
            version: updated!.version,
            nativeOperationId: (locked.nativeReference as Record<string, unknown> | null)?.operationId ?? null,
            nativeType: (locked.nativeReference as Record<string, unknown> | null)?.type ?? null,
            note: parsed.note,
          },
        }, tx);
        return { hop: updated!, outboxId: null as string | null, replay: false };
      }
      const req = parsed.humanRequest as Record<string, unknown>;
      const [issue] = await tx
        .select({ id: issues.id })
        .from(issues)
        .where(and(eq(issues.id, input.issueId), eq(issues.companyId, input.companyId)));
      if (!issue) throw escalationError(404, "issue_not_found", "Issue not found");
      const parsedHumanRequest = createIssueThreadInteractionSchema.parse(req) as Record<string, unknown>;
      const payload = parsedHumanRequest.payload as Record<string, unknown>;
      const continuationPolicy = typeof parsedHumanRequest.continuationPolicy === "string" ? parsedHumanRequest.continuationPolicy : "wake_assignee";
      const interactionInsert: typeof issueThreadInteractions.$inferInsert = {
          companyId: input.companyId,
          issueId: input.issueId,
          kind: String(parsedHumanRequest.kind),
          status: "pending",
          continuationPolicy,
          requestedResolverPolicy: "human_only",
          effectiveResolverPolicy: "human_only",
          resolverPolicyProvenance: "explicit",
          effectiveResolverPolicySource: "requested",
          title: typeof parsedHumanRequest.title === "string" ? parsedHumanRequest.title : null,
          summary: typeof parsedHumanRequest.summary === "string" ? parsedHumanRequest.summary : null,
          createdByAgentId: input.actorAgentId,
          addresseeUserId: String(parsedHumanRequest.addresseeUserId),
          payload: payload as never,
      };
      const [interaction] = await tx
        .insert(issueThreadInteractions)
        .values(interactionInsert)
        .returning();
      const [updated] = await tx
        .update(escalationHops)
        .set({
          status: "presented",
          presentation: "ordinary",
          humanRequest: parsedHumanRequest,
          version: locked.version + 1,
          decisionKey: parsed.idempotencyKey,
          decisionFingerprint,
          decisionNote: parsed.note,
          resolvedByAgentId: input.actorAgentId,
          resolvedAt: now,
          successorInteractionId: interaction!.id,
          updatedAt: now,
        })
        .where(eq(escalationHops.id, locked.id))
        .returning();
      await policyService.logAudit({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: locked.id,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_referral_presented_ordinary",
        policyGeneration: policy.generation,
        details: {
          transition: "pending->presented",
          presentation: "ordinary",
          version: updated!.version,
          successorInteractionId: interaction!.id,
          addresseeUserId: parsedHumanRequest.addresseeUserId,
          kind: parsedHumanRequest.kind,
          note: parsed.note,
        },
      }, tx);
      return { hop: { ...updated!, successorId: interaction!.id }, outboxId: null as string | null, replay: false };
    });
    if (outcome.outboxId && !outcome.replay) await deliverOutboxEvent(outcome.outboxId);
    const latest = await db.select().from(escalationHops).where(eq(escalationHops.id, rawHop.id)).then((rows) => rows[0]!);
    const body = {
      id: latest.id,
      status: latest.status === "presented" ? "presented" : latest.status,
      successorId: latest.status === "forwarded" || latest.status === "presented"
        ? latest.successorId ?? latest.successorInteractionId ?? null
        : null,
      version: latest.version,
    };
    if (outcome.replay && rawHop.decisionFingerprint === decisionFingerprint) {
      return { status: 200, body: decisionReceipt(rawHop), replayed: true, outboxId: null };
    }
    return { status: 200, body, replayed: false, outboxId: outcome.outboxId ?? null };
  }

  async function listManagerReviewHops(companyId: string, issueId: string) {
    return db
      .select()
      .from(escalationHops)
      .where(and(eq(escalationHops.companyId, companyId), eq(escalationHops.issueId, issueId)));
  }

  async function withdrawHop(input: {
    companyId: string;
    issueId: string;
    hopId: string;
    actorUserId: string;
  }) {
    return db.transaction(async (tx) => {
      const [locked] = await tx
        .select()
        .from(escalationHops)
        .where(and(
          eq(escalationHops.id, input.hopId),
          eq(escalationHops.companyId, input.companyId),
          eq(escalationHops.issueId, input.issueId),
        ))
        .for("update");
      if (!locked) throw escalationError(404, "interaction_not_found", "Manager review not found");
      if (locked.status !== "pending") throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      const now = new Date();
      const [updated] = await tx
        .update(escalationHops)
        .set({ status: "withdrawn", updatedAt: now, resolvedAt: now })
        .where(eq(escalationHops.id, locked.id))
        .returning();
      await policyService.logAudit({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: locked.id,
        actorType: "user",
        actorId: input.actorUserId,
        action: "manager_review_withdrawn",
        details: { transition: "pending->withdrawn" },
      }, tx);
      return updated!;
    });
  }

  async function pendingActionableHopsForViewer(companyId: string, viewerAgentId: string | null, viewerUserId: string | null) {
    const rows = await db
      .select({
        hopId: escalationHops.id,
        issueId: escalationHops.issueId,
        addresseeAgentId: escalationHops.addresseeAgentId,
        status: escalationHops.status,
      })
      .from(escalationHops)
      .where(and(
        eq(escalationHops.companyId, companyId),
        eq(escalationHops.status, "pending"),
        viewerAgentId ? eq(escalationHops.addresseeAgentId, viewerAgentId) : sql`false`,
      ));
    if (!viewerAgentId) return [];
    return rows;
  }

  return {
    createManagerReview,
    stageProtectedReferral,
    decide,
    deliverOutboxEvent,
    processPendingOutbox,
    listManagerReviewHops,
    withdrawHop,
    pendingActionableHopsForViewer,
  };
}
