import { createHash } from "node:crypto";
import { and, asc, eq, inArray, isNull, lte, or, sql } from "drizzle-orm";
import {
  agents,
  authUsers,
  companyMemberships,
  escalationHops,
  escalationOutboxEvents,
  escalationPresentationJobs,
  heartbeatRuns,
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
type PresentationJobRow = typeof escalationPresentationJobs.$inferSelect;

const OUTBOX_MAX_ATTEMPTS = 5;
const OUTBOX_DISPATCH_LEASE_MS = 60_000;
const PRESENTATION_LEASE_MS = 30_000;
const MAX_PRESENTATION_ATTEMPTS = 5;
const NATIVE_REFERENCE_TYPES = new Set([
  "connection_intent",
  "credential_entry",
  "secret_approval",
  "governed_tool",
  "tool_action",
  "board_approval",
  "founder_ratification",
  "approval",
  "destructive_operation",
  "external_send",
  "publication",
  "spend",
  "commercial_commitment",
  "access_grant",
  "permission_change",
  "production_change",
  "main_merge",
]);

const PROTECTED_PAYLOAD_KEYS = new Set([
  "toolaction",
  "secretproposal",
  "projectgitauthorization",
  "qualityreview",
  "approvalid",
  "approvaltarget",
  "requireduserids",
  "requiredvoterids",
  "boarduserid",
  "requireduserid",
  "quorum",
  "destination",
  "content",
  "exactcontent",
  "amount",
  "currency",
  "counterparty",
  "terms",
  "principal",
  "privilege",
  "environment",
  "exactchange",
  "repository",
  "repo",
  "base",
  "basebranch",
  "headsha",
  "expectedheadsha",
  "production",
  "accessgrant",
  "permissionchange",
  "mainmerge",
  "externalsend",
  "publication",
  "spend",
  "merge",
]);
const PROTECTED_KINDS = new Set([
  "connection_intent",
  "suggest_routine",
  "recommend_routine_template",
  "propose_responsibility_bar",
  "propose_automation",
  "propose_dashboard_changes",
  "manager_review",
]);

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stableJson(item)}`).join(",")}}`;
}

function fingerprint(value: unknown) {
  return createHash("sha256").update(stableJson(value)).digest("hex");
}

function normalizeKey(value: string) {
  return value.replace(/[^a-z0-9]/gi, "").toLowerCase();
}

function containsProtectedPayloadKey(value: unknown, seen = new Set<unknown>()): boolean {
  if (!value || typeof value !== "object") return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) return value.some((item) => containsProtectedPayloadKey(item, seen));
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (PROTECTED_PAYLOAD_KEYS.has(normalizeKey(key))) return true;
    if (containsProtectedPayloadKey(item, seen)) return true;
  }
  return false;
}

function isProtectedDowngrade(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return true;
  const record = value as Record<string, unknown>;
  const kind = typeof record.kind === "string" ? record.kind : "";
  if (PROTECTED_KINDS.has(kind)) return true;
  // Ordinary presentation only supports the two closed §2 request kinds.
  if (kind !== "ask_user_questions" && kind !== "request_confirmation") return true;
  if (containsProtectedPayloadKey(record.payload)) return true;
  if (kind === "request_confirmation") {
    const payload = record.payload && typeof record.payload === "object" && !Array.isArray(record.payload)
      ? record.payload as Record<string, unknown>
      : {};
    if (
      payload.toolAction !== undefined
      || payload.secretProposal !== undefined
      || payload.projectGitAuthorization !== undefined
      || payload.qualityReview !== undefined
    ) return true;
  }
  return false;
}

function decisionReceipt(hop: HopRow) {
  if (hop.status === "pending" && hop.presenting) {
    return {
      id: hop.id,
      status: "presenting",
      presenting: true,
      successorId: null,
      version: hop.version,
    };
  }
  return {
    id: hop.id,
    status: hop.status === "pending" ? "pending" : hop.status,
    presenting: false,
    successorId: hop.status === "forwarded" || hop.status === "presented"
      ? hop.successorId ?? hop.successorInteractionId ?? null
      : null,
    version: hop.version,
  };
}

async function issueWorkAuthorIds(executor: Db, issueId: string) {
  const [issue] = await executor
    .select({
      createdByAgentId: issues.createdByAgentId,
      assigneeAgentId: issues.assigneeAgentId,
      executionRunId: issues.executionRunId,
      createdByUserId: issues.createdByUserId,
    })
    .from(issues)
    .where(eq(issues.id, issueId));
  const authors = new Set<string>();
  if (issue?.createdByAgentId) authors.add(issue.createdByAgentId);
  if (issue?.assigneeAgentId) authors.add(issue.assigneeAgentId);
  if (issue?.executionRunId) {
    const [run] = await executor
      .select({ agentId: heartbeatRuns.agentId })
      .from(heartbeatRuns)
      .where(eq(heartbeatRuns.id, issue.executionRunId));
    if (run?.agentId) authors.add(run.agentId);
  }
  return [...authors];
}

type NativeReceipt = Record<string, unknown> & {
  operationId?: string;
  jobId?: string;
  hopId?: string;
  interactionId?: string;
  successorInteractionId?: string;
  targetRevisionId?: string;
  requesterAgentId?: string;
  type?: string;
};

type PresentationAdapter = {
  dispatch: (ctx: { hop: HopRow; job: PresentationJobRow }) => Promise<
    | { status: "pending" }
    | { status: "presented"; receipt: NativeReceipt }
    | { status: "rejected"; reason?: string; stale?: boolean }
  >;
  revoke?: (ctx: { hop: HopRow; job: PresentationJobRow }, reason: string) => Promise<void>;
};

type EscalationRoutingOptions = {
  wakeup?: (agentId: string, opts: Record<string, unknown>) => Promise<unknown>;
  presentationAdapters?: Record<string, PresentationAdapter>;
  now?: () => Date;
};

export function escalationRoutingService(db: Db, options: EscalationRoutingOptions = {}) {
  const policyService = escalationPolicyService(db);
  const wakeup = options.wakeup ?? ((agentId, wakeOpts) => heartbeatService(db).wakeup(agentId, wakeOpts as never));
  const nowFn = options.now ?? (() => new Date());

  function nativeReferenceRecord(hop: HopRow): Record<string, unknown> {
    return hop.nativeReference && typeof hop.nativeReference === "object" && !Array.isArray(hop.nativeReference)
      ? hop.nativeReference as Record<string, unknown>
      : {};
  }

  function nativeTypeOf(reference: Record<string, unknown>) {
    const raw = reference.type ?? reference.nativeType ?? reference.kind;
    return typeof raw === "string" && raw.trim() ? raw.trim().toLowerCase() : "unknown";
  }

  function adapterFor(reference: Record<string, unknown>) {
    const type = nativeTypeOf(reference);
    return options.presentationAdapters?.[type]
      ?? options.presentationAdapters?.["*"]
      ?? {
        dispatch: async () => ({ status: "pending" as const }),
      };
  }

  function nativeReferenceStaleReason(hop: HopRow, now: Date): string | null {
    const ref = nativeReferenceRecord(hop);
    if (typeof ref.operationId !== "string" || !ref.operationId.trim()) return "missing_operation_id";
    const type = nativeTypeOf(ref);
    if (type === "unknown") return "unknown_native_type";
    if (NATIVE_REFERENCE_TYPES.size > 0 && !NATIVE_REFERENCE_TYPES.has(type) && !options.presentationAdapters?.[type] && !options.presentationAdapters?.["*"]) {
      return "unknown_native_type";
    }
    if (ref.revoked === true || typeof ref.revokedAt === "string") return "revoked";
    if (typeof ref.status === "string" && ["revoked", "expired", "cancelled"].includes(ref.status.toLowerCase())) {
      return `native_${ref.status.toLowerCase()}`;
    }
    const expiryValue = ref.expiresAt ?? ref.expires_at ?? ref.expiry;
    if (typeof expiryValue === "string" || expiryValue instanceof Date) {
      const expiry = expiryValue instanceof Date ? expiryValue : new Date(expiryValue);
      if (!Number.isNaN(expiry.getTime()) && expiry.getTime() <= now.getTime()) return "expired";
    }
    if (
      typeof ref.requesterAgentId === "string"
      && ref.requesterAgentId !== hop.originalCreatorAgentId
    ) return "requester_mismatch";
    if (
      typeof ref.originSenderAgentId === "string"
      && ref.originSenderAgentId !== hop.originSenderAgentId
    ) return "requester_mismatch";
    if (
      typeof ref.targetRevisionId === "string"
      && hop.targetRevisionId
      && ref.targetRevisionId !== hop.targetRevisionId
    ) return "target_revision_mismatch";
    if (
      typeof ref.targetRevisionId === "string"
      && !hop.targetRevisionId
    ) return "target_revision_mismatch";
    if (
      typeof ref.bindingRevision === "string"
      && hop.targetRevisionId
      && ref.bindingRevision !== hop.targetRevisionId
    ) return "binding_revision_mismatch";
    return null;
  }

  async function validatePresentationContext(
    hop: HopRow,
    now: Date,
    executor: Db = db,
  ): Promise<
    | { ok: true; policy: EscalationPolicyDocument; issueFound: true }
    | { ok: false; reason: string }
  > {
    const staleRef = nativeReferenceStaleReason(hop, now);
    if (staleRef) return { ok: false, reason: staleRef };
    const policy = await escalationPolicyService(executor).getEffective(hop.companyId);
    if (policy.mode !== "enforce") return { ok: false, reason: "policy_not_enforce" };
    if (policy.generation !== hop.policyGeneration) return { ok: false, reason: "policy_generation_stale" };
    const agentRows = await escalationPolicyService(executor).loadAgentRows(hop.companyId);
    if (!isEligibleEscalationAgent(agentRows.get(hop.addresseeAgentId))) {
      return { ok: false, reason: "addressee_ineligible" };
    }
    if (!isEligibleEscalationAgent(agentRows.get(hop.senderAgentId))) {
      return { ok: false, reason: "requester_ineligible" };
    }
    if (
      hop.addresseeAgentId === hop.originalCreatorAgentId
      || hop.addresseeAgentId === hop.senderAgentId
      || hop.workAuthorAgentIds.includes(hop.addresseeAgentId)
    ) {
      return { ok: false, reason: "route_changed" };
    }
    const route = computeNextManagerHop(hop.senderAgentId, policy, agentRows);
    if (!route.ok || route.nextHopAgentId !== hop.addresseeAgentId) {
      return { ok: false, reason: "route_changed" };
    }
    const [issue] = await executor
      .select({ id: issues.id, companyId: issues.companyId })
      .from(issues)
      .where(and(eq(issues.id, hop.issueId), eq(issues.companyId, hop.companyId)));
    if (!issue) return { ok: false, reason: "issue_not_found" };
    return { ok: true, policy, issueFound: true };
  }

  async function inboxEventWakeAllowed(event: typeof escalationOutboxEvents.$inferSelect, wakeAgentId: string) {
    const agentRows = await policyService.loadAgentRows(event.companyId);
    if (!isEligibleEscalationAgent(agentRows.get(wakeAgentId))) return "recipient_ineligible";
    if (!event.hopId) return null;
    const [hop] = await db.select().from(escalationHops).where(eq(escalationHops.id, event.hopId));
    if (!hop) return "hop_missing";
    if (event.eventType === "manager_review_requested" || event.eventType === "manager_review_forwarded") {
      if (hop.status !== "pending") return "hop_terminal";
      if (hop.presenting) return "hop_presenting";
      if (hop.addresseeAgentId !== wakeAgentId) return "recipient_mismatch";
      return null;
    }
    if (event.eventType === "manager_review_answered" && hop.status !== "answered") return "hop_terminal";
    if (event.eventType === "manager_review_returned" && hop.status !== "returned") return "hop_terminal";
    return null;
  }

  async function deliverOutboxEvent(eventId: string) {
    const now = nowFn();
    const [claimed] = await db
      .update(escalationOutboxEvents)
      .set({
        status: "dispatching",
        claimedAt: now,
        attempts: sql`${escalationOutboxEvents.attempts} + 1`,
      })
      .where(and(
        eq(escalationOutboxEvents.id, eventId),
        lte(escalationOutboxEvents.nextAttemptAt, now),
        or(
          eq(escalationOutboxEvents.status, "pending"),
          and(
            eq(escalationOutboxEvents.status, "dispatching"),
            lte(escalationOutboxEvents.claimedAt, new Date(now.getTime() - OUTBOX_DISPATCH_LEASE_MS)),
          ),
        ),
      ))
      .returning();
    if (!claimed) {
      const [existing] = await db
        .select()
        .from(escalationOutboxEvents)
        .where(eq(escalationOutboxEvents.id, eventId));
      if (!existing) return { delivered: false, alreadyDelivered: false };
      if (existing.status === "delivered") return { delivered: false, alreadyDelivered: true };
      if (existing.status === "dispatching") return { delivered: false, alreadyDelivered: false, inFlight: true };
      return { delivered: false, alreadyDelivered: false };
    }
    const payload = claimed.payload as Record<string, unknown>;
    const wakeAgentId = typeof payload.wakeAgentId === "string" ? payload.wakeAgentId : null;
    let failureReason: string | null = null;
    let terminal = false;
    if (!wakeAgentId) {
      failureReason = "missing_wake_agent";
      terminal = true;
    } else {
      failureReason = await inboxEventWakeAllowed(claimed, wakeAgentId);
      if (failureReason === "recipient_ineligible" || failureReason === "hop_missing") terminal = true;
    }
    if (!failureReason && wakeAgentId) {
      try {
        await wakeup(wakeAgentId, {
          source: "escalation",
          reason: claimed.eventType,
          idempotencyKey: claimed.dedupeKey,
          payload: {
            eventId: claimed.id,
            eventType: claimed.eventType,
            issueId: claimed.issueId,
            hopId: claimed.hopId,
          },
          contextSnapshot: { issueId: claimed.issueId },
        });
      } catch (error) {
        failureReason = error instanceof Error ? `wakeup_failed:${error.message.slice(0, 240)}` : "wakeup_failed";
      }
    }
    if (failureReason) {
      const finalAttempt = terminal || claimed.attempts >= OUTBOX_MAX_ATTEMPTS;
      const nextAttemptAt = new Date(now.getTime() + Math.min(60_000, 1_000 * 2 ** Math.max(0, claimed.attempts - 1)));
      await db
        .update(escalationOutboxEvents)
        .set({
          status: finalAttempt ? "failed" : "pending",
          nextAttemptAt,
          lastError: failureReason,
          claimedAt: null,
        })
        .where(and(eq(escalationOutboxEvents.id, eventId), eq(escalationOutboxEvents.status, "dispatching")));
      return { delivered: false, alreadyDelivered: false, failed: true, reason: failureReason };
    }
    const [delivered] = await db
      .update(escalationOutboxEvents)
      .set({ status: "delivered", deliveredAt: now, claimedAt: null, lastError: null })
      .where(and(eq(escalationOutboxEvents.id, eventId), eq(escalationOutboxEvents.status, "dispatching")))
      .returning();
    return { delivered: Boolean(delivered), alreadyDelivered: false };
  }

  async function processPendingOutbox(companyId: string) {
    const rows = await db
      .select({ id: escalationOutboxEvents.id })
      .from(escalationOutboxEvents)
      .where(and(
        eq(escalationOutboxEvents.companyId, companyId),
        lte(escalationOutboxEvents.nextAttemptAt, nowFn()),
        or(
          eq(escalationOutboxEvents.status, "pending"),
          and(
            eq(escalationOutboxEvents.status, "dispatching"),
            lte(escalationOutboxEvents.claimedAt, new Date(nowFn().getTime() - OUTBOX_DISPATCH_LEASE_MS)),
          ),
        ),
      ))
      .orderBy(asc(escalationOutboxEvents.createdAt))
      .limit(100);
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
    const requestFingerprint = fingerprint(parsed);
    const existingByKey = () => db
      .select()
      .from(escalationHops)
      .where(and(
        eq(escalationHops.companyId, input.companyId),
        eq(escalationHops.issueId, input.issueId),
        eq(escalationHops.originSenderAgentId, input.actorAgentId!),
        eq(escalationHops.idempotencyKey, parsed.idempotencyKey),
      ));
    const committedReplay = (await existingByKey())[0];
    if (committedReplay) {
      if (committedReplay.requestFingerprint !== requestFingerprint) {
        throw escalationError(409, "key_conflict", "Use a new key for a different request.");
      }
      return {
        status: 201,
        body: {
          id: committedReplay.id,
          status: committedReplay.status,
          addresseeAgentId: committedReplay.addresseeAgentId,
          version: committedReplay.version,
        },
        replayed: true,
      };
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
        reason: "human_route_forbidden",
        policyGeneration: policy.generation,
      });
      throw escalationError(403, "human_route_forbidden", "Send a manager_review to your department lead or executive.");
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
      if (hop.code === "human_route_forbidden" || hop.code === "manager_route_required") {
        throw escalationError(403, hop.code, hop.message);
      }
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
    if (workAuthorIds.length === 0) {
      await auditDenial({
        companyId: input.companyId,
        issueId: input.issueId,
        actorType: "agent",
        actorId: input.actorAgentId,
        action: "manager_review_create_denied",
        reason: "route_unavailable",
        policyGeneration: policy.generation,
      });
      throw escalationError(422, "route_unavailable", "Authorship evidence is missing; routing is blocked.");
    }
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
        const provenanceIds = [...new Set([
          ...workAuthorIds,
          ...await issueWorkAuthorIds(tx as unknown as Db, input.issueId),
        ])];
        if (provenanceIds.includes(hop.nextHopAgentId!)) {
          await policyService.logAudit({
            companyId: input.companyId,
            issueId: input.issueId,
            actorType: "agent",
            actorId: input.actorAgentId,
            action: "manager_review_create_denied",
            reason: "route_unavailable",
            policyGeneration: policy.generation,
          }, tx);
          throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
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
            workAuthorAgentIds: provenanceIds,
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
            actorRunId: input.actorRunId ?? null,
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
    const nativeType = nativeTypeOf(input.nativeReference);
    if (nativeType === "unknown" || (NATIVE_REFERENCE_TYPES.size > 0 && !NATIVE_REFERENCE_TYPES.has(nativeType) && !options.presentationAdapters?.[nativeType] && !options.presentationAdapters?.["*"])) {
      throw escalationError(400, "invalid_interaction", "Native staging requires a supported native operation type.");
    }
    const stageProbe: HopRow = {
      id: "",
      companyId: input.companyId,
      issueId: input.issueId,
      kind: "manager_review",
      status: "pending",
      version: 1,
      purpose: "human_referral",
      prompt: input.prompt,
      targetRevisionId: input.targetRevisionId ?? null,
      originalCreatorAgentId: input.creatorAgentId,
      originSenderAgentId: input.creatorAgentId,
      senderAgentId: input.creatorAgentId,
      addresseeAgentId: input.creatorAgentId,
      predecessorId: null,
      successorId: null,
      policyGeneration: policy.generation,
      routeSnapshot: {},
      workAuthorAgentIds: [],
      presentation: null,
      humanRequest: null,
      nativeReference: input.nativeReference,
      successorInteractionId: null,
      idempotencyKey: input.idempotencyKey,
      requestFingerprint: "",
      decisionKey: null,
      decisionFingerprint: null,
      decisionNote: null,
      resolvedByAgentId: null,
      presenting: false,
      outboxEventId: null,
      resolvedAt: null,
      createdAt: nowFn(),
      updatedAt: nowFn(),
    };
    const staleReference = nativeReferenceStaleReason(stageProbe, nowFn());
    if (staleReference) {
      throw escalationError(409, "stale_review", "The native request is expired or revoked; start a new request.");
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
      const workAuthorIds = [...new Set([...await issueWorkAuthorIds(tx as unknown as Db, input.issueId)])];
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

  async function revokeQuarantinedPresentation(hop: HopRow, job: PresentationJobRow, reason: string) {
    const adapter = adapterFor(nativeReferenceRecord(hop));
    if (!adapter.revoke) return;
    try {
      await adapter.revoke({ hop, job }, reason);
    } catch (error) {
      await auditDenial({
        companyId: hop.companyId,
        issueId: hop.issueId,
        hopId: hop.id,
        actorType: "system",
        actorId: "presentation-reconciler",
        action: "manager_referral_revoke_failed",
        reason,
        policyGeneration: hop.policyGeneration,
        details: { jobId: job.id, message: error instanceof Error ? error.message.slice(0, 240) : "revoke_failed" },
      });
    }
  }

  async function quarantinePresentationTx(
    tx: Parameters<Parameters<Db["transaction"]>[0]>[0],
    hop: HopRow,
    job: PresentationJobRow,
    reason: string,
    receipt?: Record<string, unknown> | null,
    policyGeneration?: number | null,
  ) {
    const now = nowFn();
    const [updatedJob] = await tx
      .update(escalationPresentationJobs)
      .set({
        status: "quarantined",
        lastError: reason,
        receipt: receipt ?? null,
        leaseExpiresAt: null,
        updatedAt: now,
      })
      .where(and(
        eq(escalationPresentationJobs.id, job.id),
        eq(escalationPresentationJobs.status, job.status),
      ))
      .returning();
    await tx
      .update(escalationHops)
      .set({ presenting: false, updatedAt: now })
      .where(and(eq(escalationHops.id, hop.id), eq(escalationHops.status, "pending")));
    await escalationPolicyService(tx as unknown as Db).logAudit({
      companyId: hop.companyId,
      issueId: hop.issueId,
      hopId: hop.id,
      actorType: "system",
      actorId: "presentation-reconciler",
      action: "manager_referral_presentation_quarantined",
      reason,
      policyGeneration: policyGeneration ?? hop.policyGeneration,
      details: {
        transition: "presenting->quarantined",
        jobId: job.id,
        operationId: job.operationId,
        nativeType: job.nativeType,
        successorInteractionId: typeof receipt?.interactionId === "string" ? receipt.interactionId : null,
      },
    }, tx);
    return updatedJob ?? job;
  }

  async function dispatchPresentationJob(jobId: string): Promise<{
    status: "pending" | "presented" | "acknowledged" | "quarantined" | "missing";
    job?: PresentationJobRow;
    hop?: HopRow;
    reason?: string;
  }> {
    const now = nowFn();
    const claimed = await db.transaction(async (tx) => {
      const [job] = await tx
        .select()
        .from(escalationPresentationJobs)
        .where(eq(escalationPresentationJobs.id, jobId))
        .for("update");
      if (!job) return { kind: "missing" as const };
      if (job.status === "acknowledged" || job.status === "quarantined") {
        return { kind: "settled" as const, job };
      }
      if (job.status === "dispatched" && job.leaseExpiresAt && job.leaseExpiresAt.getTime() > now.getTime()) {
        return { kind: "inflight" as const, job };
      }
      const [hop] = await tx
        .select()
        .from(escalationHops)
        .where(eq(escalationHops.id, job.hopId))
        .for("update");
      if (!hop) {
        const [quarantined] = await tx
          .update(escalationPresentationJobs)
          .set({
            status: "quarantined",
            lastError: "hop_missing",
            leaseExpiresAt: null,
            updatedAt: now,
          })
          .where(eq(escalationPresentationJobs.id, job.id))
          .returning();
        await escalationPolicyService(tx as unknown as Db).logAudit({
          companyId: job.companyId,
          issueId: job.issueId,
          hopId: job.hopId,
          actorType: "system",
          actorId: "presentation-reconciler",
          action: "manager_referral_presentation_quarantined",
          reason: "hop_missing",
          details: { jobId: job.id, operationId: job.operationId },
        }, tx);
        return { kind: "quarantined" as const, job: quarantined ?? job };
      }
      if (hop.status !== "pending" || !hop.presenting || !hop.decisionKey) {
        const quarantined = await quarantinePresentationTx(tx, hop, job, "hop_not_presenting", job.receipt);
        return { kind: "quarantined" as const, job: quarantined, hop };
      }
      if (job.attempts >= MAX_PRESENTATION_ATTEMPTS) {
        const quarantined = await quarantinePresentationTx(tx, hop, job, "presentation_attempts_exhausted", job.receipt);
        return { kind: "quarantined" as const, job: quarantined, hop };
      }
      const validation = await validatePresentationContext(hop, now, tx as unknown as Db);
      if (!validation.ok) {
        const quarantined = await quarantinePresentationTx(tx, hop, job, validation.reason, job.receipt);
        return { kind: "quarantined" as const, job: quarantined, hop };
      }
      const [updated] = await tx
        .update(escalationPresentationJobs)
        .set({
          status: "dispatched",
          attempts: job.attempts + 1,
          leaseExpiresAt: new Date(now.getTime() + PRESENTATION_LEASE_MS),
          lastError: null,
          updatedAt: now,
        })
        .where(and(eq(escalationPresentationJobs.id, job.id), eq(escalationPresentationJobs.status, job.status)))
        .returning();
      if (!updated) return { kind: "inflight" as const, job };
      return { kind: "claimed" as const, job: updated, hop };
    });
    if (claimed.kind === "missing") return { status: "missing" };
    if (claimed.kind === "settled") {
      const hop = await db.select().from(escalationHops).where(eq(escalationHops.id, claimed.job.hopId)).then((rows) => rows[0]);
      if (claimed.job.status === "quarantined") {
        if (hop) await revokeQuarantinedPresentation(hop, claimed.job, claimed.job.lastError ?? "quarantined");
        return { status: "quarantined", job: claimed.job, hop, reason: claimed.job.lastError ?? "quarantined" };
      }
      return { status: "acknowledged", job: claimed.job, hop };
    }
    if (claimed.kind === "quarantined") {
      if (claimed.hop) await revokeQuarantinedPresentation(claimed.hop, claimed.job, claimed.job.lastError ?? "quarantined");
      return { status: "quarantined", job: claimed.job, hop: claimed.hop, reason: claimed.job.lastError ?? "quarantined" };
    }
    if (claimed.kind === "inflight") {
      const hop = await db.select().from(escalationHops).where(eq(escalationHops.id, claimed.job.hopId)).then((rows) => rows[0]);
      return { status: "pending", job: claimed.job, hop };
    }
    const hop = claimed.hop;
    const job = claimed.job;
    let outcome:
      | { status: "pending" }
      | { status: "presented"; receipt: NativeReceipt }
      | { status: "rejected"; reason?: string; stale?: boolean };
    try {
      outcome = await adapterFor(nativeReferenceRecord(hop)).dispatch({ hop, job });
    } catch (error) {
      outcome = {
        status: "rejected",
        reason: error instanceof Error ? error.message.slice(0, 240) : "dispatch_failed",
      };
    }
    if (outcome.status === "presented") {
      const reconciled = await reconcilePresentationReceipt(job.id, outcome.receipt);
      return { status: reconciled.status === "presented" ? "presented" : reconciled.status === "quarantined" ? "quarantined" : "pending", job: reconciled.job, hop: reconciled.hop, reason: reconciled.reason };
    }
    if (outcome.status === "rejected") {
      if (outcome.stale) {
        const quarantine = await db.transaction(async (tx) => {
          const [lockedJob] = await tx.select().from(escalationPresentationJobs).where(eq(escalationPresentationJobs.id, job.id)).for("update");
          const [lockedHop] = await tx.select().from(escalationHops).where(eq(escalationHops.id, hop.id)).for("update");
          if (!lockedJob || !lockedHop || lockedJob.status !== "dispatched") return { job: lockedJob ?? job, hop: lockedHop ?? hop };
          const updated = await quarantinePresentationTx(tx, lockedHop, lockedJob, outcome.reason ?? "native_rejected_stale");
          return { job: updated, hop: lockedHop };
        });
        await revokeQuarantinedPresentation(quarantine.hop, quarantine.job, outcome.reason ?? "native_rejected_stale");
        return { status: "quarantined", job: quarantine.job, hop: quarantine.hop, reason: outcome.reason ?? "native_rejected_stale" };
      }
      const retryAt = new Date(now.getTime() + Math.min(60_000, 1_000 * 2 ** Math.max(0, job.attempts - 1)));
      // Keep the durable backoff in leaseExpiresAt so the event-driven worker
      // does not retry a rejected native presentation before its next window.
      const [updated] = await db
        .update(escalationPresentationJobs)
        .set({
          status: "dispatched",
          leaseExpiresAt: retryAt,
          lastError: outcome.reason ?? "native_rejected",
          updatedAt: now,
        })
        .where(and(eq(escalationPresentationJobs.id, job.id), eq(escalationPresentationJobs.status, "dispatched")))
        .returning();
      return { status: "pending", job: updated ?? job, hop, reason: outcome.reason };
    }
    const [pending] = await db
      .update(escalationPresentationJobs)
      .set({ status: "pending", leaseExpiresAt: null, updatedAt: now })
      .where(and(eq(escalationPresentationJobs.id, job.id), eq(escalationPresentationJobs.status, "dispatched")))
      .returning();
    return { status: "pending", job: pending ?? job, hop };
  }

  async function reconcilePresentationReceipt(jobId: string, receipt: NativeReceipt): Promise<{
    status: "presented" | "acknowledged" | "quarantined";
    job: PresentationJobRow;
    hop: HopRow;
    reason?: string;
    already?: boolean;
  }> {
    const result = await db.transaction(async (tx) => {
      const [job] = await tx
        .select()
        .from(escalationPresentationJobs)
        .where(eq(escalationPresentationJobs.id, jobId))
        .for("update");
      if (!job) throw escalationError(404, "interaction_not_found", "Presentation job not found");
      const [hop] = await tx
        .select()
        .from(escalationHops)
        .where(eq(escalationHops.id, job.hopId))
        .for("update");
      if (!hop) throw escalationError(404, "interaction_not_found", "Manager review not found");
      if (job.status === "acknowledged") {
        if (job.receipt && fingerprint(job.receipt) !== fingerprint(receipt)) {
          return {
            status: "quarantined" as const,
            job: { ...job, lastError: "receipt_conflict" },
            hop,
            reason: "receipt_conflict",
          };
        }
        return { status: "acknowledged" as const, job, hop, already: true };
      }
      if (job.status === "quarantined") {
        return { status: "quarantined" as const, job, hop, reason: job.lastError ?? "quarantined" };
      }
      const now = nowFn();
      const ref = nativeReferenceRecord(hop);
      let mismatch: string | null = null;
      if (hop.status !== "pending" || !hop.presenting || !hop.decisionKey) mismatch = "hop_not_presenting";
      else if (receipt.status && ["rejected", "revoked", "expired", "failed", "cancelled"].includes(String(receipt.status).toLowerCase())) mismatch = "native_receipt_terminal";
      else if (typeof receipt.jobId === "string" && receipt.jobId !== job.id) mismatch = "job_mismatch";
      else if (typeof receipt.hopId === "string" && receipt.hopId !== hop.id) mismatch = "hop_mismatch";
      else if (typeof receipt.operationId !== "string" || receipt.operationId !== job.operationId) mismatch = "operation_mismatch";
      else if (typeof receipt.type === "string" && receipt.type.toLowerCase() !== job.nativeType) mismatch = "native_type_mismatch";
      else if (
        ["destination", "content", "exactContent", "amount", "currency", "counterparty", "terms", "termsRevision", "principal", "privilege", "environment", "exactChange", "repository", "repo", "base", "baseBranch", "headSha", "expectedHeadSha"].some((key) =>
          ref[key] !== undefined && receipt[key] !== undefined && stableJson(receipt[key]) !== stableJson(ref[key])
        )
      ) mismatch = "binding_changed";
      else if (receipt.revoked === true || (typeof receipt.revokedAt === "string" && receipt.revokedAt.trim().length > 0)) mismatch = "revoked";
      else if (receipt.expiresAt !== undefined && receipt.expiresAt !== null) {
        const expires = receipt.expiresAt instanceof Date ? receipt.expiresAt : new Date(String(receipt.expiresAt));
        if (!Number.isNaN(expires.getTime()) && expires.getTime() <= now.getTime()) mismatch = "expired";
      }
      else if (typeof receipt.requesterAgentId === "string" && receipt.requesterAgentId !== hop.originalCreatorAgentId) mismatch = "requester_mismatch";
      else if (hop.targetRevisionId && receipt.targetRevisionId !== hop.targetRevisionId) mismatch = "target_revision_mismatch";
      else if (typeof receipt.targetRevisionId === "string" && !hop.targetRevisionId) mismatch = "target_revision_mismatch";
      else if (typeof receipt.bindingRevision === "string" && receipt.bindingRevision !== (ref.bindingRevision ?? hop.targetRevisionId)) mismatch = "binding_revision_mismatch";
      else if (
        typeof receipt.resolvedByUserId === "string"
        && typeof (ref.resolvedByUserId ?? ref.expectedUserId ?? ref.addresseeUserId) === "string"
        && receipt.resolvedByUserId !== (ref.resolvedByUserId ?? ref.expectedUserId ?? ref.addresseeUserId)
      ) mismatch = "human_mismatch";
      else if (
        typeof receipt.addresseeUserId === "string"
        && typeof ref.addresseeUserId === "string"
        && receipt.addresseeUserId !== ref.addresseeUserId
      ) mismatch = "human_mismatch";
      else {
        const interactionId = typeof receipt.interactionId === "string"
          ? receipt.interactionId
          : typeof receipt.successorInteractionId === "string" ? receipt.successorInteractionId : null;
        if (!interactionId) mismatch = "missing_interaction_receipt";
      }
      if (!mismatch) {
        const validation = await validatePresentationContext(hop, now, tx as unknown as Db);
        if (!validation.ok) mismatch = validation.reason;
      }
      if (mismatch) {
        const quarantined = await quarantinePresentationTx(tx, hop, job, mismatch, receipt);
        return { status: "quarantined" as const, job: quarantined, hop, reason: mismatch };
      }
      const interactionId = typeof receipt.interactionId === "string"
        ? receipt.interactionId
        : receipt.successorInteractionId as string;
      const [updatedHop] = await tx
        .update(escalationHops)
        .set({
          status: "presented",
          presentation: "native",
          presenting: false,
          successorInteractionId: interactionId,
          updatedAt: now,
        })
        .where(and(
          eq(escalationHops.id, hop.id),
          eq(escalationHops.status, "pending"),
          eq(escalationHops.presenting, true),
          eq(escalationHops.version, hop.version),
        ))
        .returning();
      if (!updatedHop) {
        const quarantined = await quarantinePresentationTx(tx, hop, job, "hop_raced", receipt);
        return { status: "quarantined" as const, job: quarantined, hop, reason: "hop_raced" };
      }
      const [updatedJob] = await tx
        .update(escalationPresentationJobs)
        .set({
          status: "acknowledged",
          receipt,
          leaseExpiresAt: null,
          lastError: null,
          updatedAt: now,
        })
        .where(eq(escalationPresentationJobs.id, job.id))
        .returning();
      await escalationPolicyService(tx as unknown as Db).logAudit({
        companyId: hop.companyId,
        issueId: hop.issueId,
        hopId: hop.id,
        actorType: "agent",
        actorId: hop.resolvedByAgentId ?? hop.addresseeAgentId,
        action: "manager_referral_presented_native",
        policyGeneration: hop.policyGeneration,
        details: {
          transition: "pending->presented",
          presentation: "native",
          version: updatedHop.version,
          jobId: job.id,
          nativeOperationId: ref.operationId ?? null,
          nativeType: ref.type ?? null,
          successorInteractionId: interactionId,
        },
      }, tx);
      return { status: "presented" as const, job: updatedJob ?? job, hop: updatedHop };
    });
    if (result.status === "quarantined" && result.reason !== "receipt_conflict") {
      await revokeQuarantinedPresentation(result.hop, result.job, result.reason ?? "quarantined");
    }
    return result;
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
    // Actor access check already passed. Replay identical committed request before mode/state checks.
    if (rawHop.decisionKey && rawHop.decisionKey === parsed.idempotencyKey) {
      if (rawHop.decisionFingerprint !== decisionFingerprint) {
        throw escalationError(409, "key_conflict", "Use a new key for a different request.");
      }
      if (rawHop.status === "pending" && rawHop.presenting) {
        const [job] = await db
          .select()
          .from(escalationPresentationJobs)
          .where(eq(escalationPresentationJobs.hopId, rawHop.id));
        if (job) {
          const dispatched = await dispatchPresentationJob(job.id);
          const latest = await db.select().from(escalationHops).where(eq(escalationHops.id, rawHop.id)).then((rows) => rows[0]!);
          if (dispatched.status === "quarantined") {
            throw escalationError(409, "stale_review", "Reload the current review and target revision.");
          }
          return {
            status: latest.status === "presented" ? 200 : 202,
            body: decisionReceipt(latest),
            presenting: latest.status !== "presented",
            replayed: true,
            outboxId: null as string | null,
          };
        }
      }
      if (rawHop.status === "pending" && !rawHop.presenting) {
        const [job] = await db
          .select()
          .from(escalationPresentationJobs)
          .where(eq(escalationPresentationJobs.hopId, rawHop.id));
        if (job?.status === "quarantined") {
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
      }
      return { status: 200, body: decisionReceipt(rawHop), replayed: true, outboxId: null as string | null };
    }
    if (policy.mode !== "enforce") {
      throw escalationError(403, "manager_route_required", "Use the designated next manager and designated_manager policy.");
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
        const [addresseeUser] = await db
          .select({ id: companyMemberships.principalId })
          .from(companyMemberships)
          .where(
            and(
              eq(companyMemberships.principalId, req.addresseeUserId),
              eq(companyMemberships.principalType, "user"),
              eq(companyMemberships.companyId, input.companyId),
              eq(companyMemberships.status, "active"),
            ),
          );
        if (!addresseeUser) {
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
        if (rawHop.targetRevisionId) {
          const payload = req.payload as Record<string, unknown> | undefined;
          const target = payload && typeof payload === "object" ? payload.target as Record<string, unknown> | undefined : undefined;
          if (target?.issueId && target.issueId !== input.issueId) {
            throw escalationError(409, "stale_review", "Reload the current review and target revision.");
          }
          const boundRevision = typeof target?.revisionId === "string" ? target.revisionId : null;
          if (req.kind !== "request_confirmation" || boundRevision !== rawHop.targetRevisionId) {
            throw escalationError(409, "stale_review", "Reload the current review and target revision.");
          }
        }
      }
    }

    const outcome = await db.transaction(async (tx) => {
      const txDb = tx as unknown as Db;
      const auditTx = (inputAudit: Parameters<typeof policyService.logAudit>[0]) =>
        escalationPolicyService(txDb).logAudit(inputAudit, tx);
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
        return {
          hop: locked,
          outboxId: null as string | null,
          replay: true,
          presentationJobId: null as string | null,
          committedPresentation: false,
        };
      }
      if (locked.status !== "pending" || locked.version !== parsed.version || locked.presenting) {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      const txPolicy = await escalationPolicyService(txDb).getEffective(input.companyId);
      if (txPolicy.mode !== "enforce") {
        throw escalationError(403, "manager_route_required", "Use the designated next manager and designated_manager policy.");
      }
      const txProvenance = [...new Set([
        ...locked.workAuthorAgentIds,
        ...await issueWorkAuthorIds(txDb, input.issueId),
      ])];
      if (
        actorAgentId === locked.originalCreatorAgentId
        || actorAgentId === locked.senderAgentId
        || txProvenance.includes(actorAgentId)
      ) {
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: "manager_decision_denied",
          reason: "resolver_forbidden",
          policyGeneration: txPolicy.generation,
        });
        throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
      }
      if (txPolicy.generation !== locked.policyGeneration || txPolicy.generation !== policy.generation) {
        await tx
          .update(escalationHops)
          .set({ status: "stale", updatedAt: nowFn() })
          .where(and(eq(escalationHops.id, locked.id), eq(escalationHops.status, "pending")));
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: input.actorAgentId,
          action: "manager_decision_denied",
          reason: "stale_review",
          policyGeneration: txPolicy.generation,
        });
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      const txAgentRows = await escalationPolicyService(txDb).loadAgentRows(input.companyId);
      if (!isEligibleEscalationAgent(txAgentRows.get(actorAgentId))) {
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: "manager_decision_denied",
          reason: "resolver_forbidden",
          policyGeneration: txPolicy.generation,
        });
        throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
      }
      const txRoute = computeNextManagerHop(locked.senderAgentId, txPolicy, txAgentRows);
      if (!txRoute.ok || txRoute.nextHopAgentId !== locked.addresseeAgentId) {
        await tx
          .update(escalationHops)
          .set({ status: "stale", updatedAt: nowFn() })
          .where(and(eq(escalationHops.id, locked.id), eq(escalationHops.status, "pending")));
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: "manager_decision_denied",
          reason: "stale_review",
          policyGeneration: txPolicy.generation,
        });
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      const txIsLead = txPolicy.leadAgentIds.includes(actorAgentId);
      const txIsExecutive = txPolicy.executiveAgentId === actorAgentId;
      if (parsed.decision === "answer" && locked.purpose !== "advice") {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      if (parsed.decision === "forward" && !txIsLead) {
        throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
      }
      if (parsed.decision === "present") {
        if (!txIsExecutive || locked.purpose !== "human_referral") {
          if (!txIsExecutive) {
            await auditTx({
              companyId: input.companyId,
              issueId: input.issueId,
              hopId: locked.id,
              actorType: "agent",
              actorId: actorAgentId,
              action: "manager_decision_denied",
              reason: "resolver_forbidden",
              policyGeneration: txPolicy.generation,
            });
            throw escalationError(403, "resolver_forbidden", "The current resolver is not authorized for this request.");
          }
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
      }
      const now = nowFn();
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
            resolvedByAgentId: actorAgentId,
            resolvedAt: now,
            updatedAt: now,
          })
          .where(and(
            eq(escalationHops.id, locked.id),
            eq(escalationHops.status, "pending"),
            eq(escalationHops.version, locked.version),
            eq(escalationHops.presenting, false),
          ))
          .returning();
        if (!updated) throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        let wakeAgentId = locked.originSenderAgentId;
        const [issue] = await tx.select({ assigneeAgentId: issues.assigneeAgentId }).from(issues).where(eq(issues.id, input.issueId));
        if (issue?.assigneeAgentId) wakeAgentId = issue.assigneeAgentId;
        const outbox = await policyService.enqueueOutbox({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          eventType: parsed.decision === "answer" ? "manager_review_answered" : "manager_review_returned",
          dedupeKey: `${locked.id}:${nextStatus}:${wakeAgentId}`,
          payload: { wakeAgentId, hopId: locked.id, issueId: input.issueId, status: nextStatus, actorAgentId, note: parsed.note },
        }, tx);
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: `${nextStatus}_by_manager`,
          policyGeneration: txPolicy.generation,
          details: { transition: `pending->${nextStatus}`, version: updated.version, note: parsed.note },
        });
        return {
          hop: updated,
          outboxId: outbox?.id ?? null,
          replay: false,
          presentationJobId: null as string | null,
          committedPresentation: false,
        };
      }
      if (parsed.decision === "forward") {
        const executive = txPolicy.executiveAgentId;
        if (!executive) throw escalationError(422, "route_unavailable", "Ask a company administrator to repair the escalation route.");
        if (txProvenance.includes(executive) || executive === locked.originalCreatorAgentId) {
          await auditTx({
            companyId: input.companyId,
            issueId: input.issueId,
            hopId: locked.id,
            actorType: "agent",
            actorId: actorAgentId,
            action: "manager_decision_denied",
            reason: "route_unavailable",
            policyGeneration: txPolicy.generation,
            details: { reason: "work_author_conflict" },
          });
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
            resolvedByAgentId: actorAgentId,
            resolvedAt: now,
            updatedAt: now,
          })
          .where(and(
            eq(escalationHops.id, locked.id),
            eq(escalationHops.status, "pending"),
            eq(escalationHops.version, locked.version),
            eq(escalationHops.presenting, false),
          ))
          .returning();
        if (!updated) throw escalationError(409, "stale_review", "Reload the current review and target revision.");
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
          policyGeneration: txPolicy.generation,
          routeSnapshot: {
            ...(locked.routeSnapshot as Record<string, unknown>),
            policyGeneration: txPolicy.generation,
            computedPath: [...txRoute.path, executive].filter((value, index, all) => all.indexOf(value) === index),
          },
          workAuthorAgentIds: [...new Set([...txProvenance, actorAgentId])],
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
          .where(and(
            eq(escalationHops.id, locked.id),
            eq(escalationHops.status, "forwarded"),
            isNull(escalationHops.successorId),
          ));
        const outbox = await policyService.enqueueOutbox({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: successor!.id,
          eventType: "manager_review_forwarded",
          dedupeKey: `${successor!.id}:requested:${executive}`,
          payload: { wakeAgentId: executive, hopId: successor!.id, predecessorId: locked.id, issueId: input.issueId, purpose: locked.purpose },
        }, tx);
        if (outbox) await tx.update(escalationHops).set({ outboxEventId: outbox.id }).where(eq(escalationHops.id, successor!.id));
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: "manager_review_forwarded",
          policyGeneration: txPolicy.generation,
          details: {
            transition: "pending->forwarded",
            version: updated.version,
            successorId: successor!.id,
            originAgentId: locked.originalCreatorAgentId,
            senderAgentId: actorAgentId,
            addresseeAgentId: executive,
            note: parsed.note,
          },
        });
        return {
          hop: { ...updated, successorId: successor!.id },
          outboxId: outbox?.id ?? null,
          replay: false,
          presentationJobId: null as string | null,
          committedPresentation: false,
        };
      }

      if (parsed.decision !== "present") {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      if (parsed.presentation === "native") {
        const ref = nativeReferenceRecord(locked);
        const staleReference = nativeReferenceStaleReason(locked, now);
        if (staleReference || !locked.nativeReference) {
          await auditTx({
            companyId: input.companyId,
            issueId: input.issueId,
            hopId: locked.id,
            actorType: "agent",
            actorId: actorAgentId,
            action: "manager_decision_denied",
            reason: "stale_review",
            policyGeneration: txPolicy.generation,
            details: { referenceReason: staleReference ?? "missing_native_reference" },
          });
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
        const [reserved] = await tx
          .update(escalationHops)
          .set({
            presentation: "native",
            presenting: true,
            version: locked.version + 1,
            decisionKey: parsed.idempotencyKey,
            decisionFingerprint,
            decisionNote: parsed.note,
            resolvedByAgentId: actorAgentId,
            resolvedAt: now,
            updatedAt: now,
          })
          .where(and(
            eq(escalationHops.id, locked.id),
            eq(escalationHops.status, "pending"),
            eq(escalationHops.version, locked.version),
            eq(escalationHops.presenting, false),
          ))
          .returning();
        if (!reserved) throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        const operationId = String(ref.operationId);
        const nativeType = nativeTypeOf(ref);
        await tx
          .insert(escalationPresentationJobs)
          .values({
            companyId: input.companyId,
            issueId: input.issueId,
            hopId: locked.id,
            operationId,
            nativeType,
            status: "pending",
          })
          .onConflictDoNothing({ target: escalationPresentationJobs.hopId });
        const job = await tx
          .select()
          .from(escalationPresentationJobs)
          .where(eq(escalationPresentationJobs.hopId, locked.id))
          .then((rows) => rows[0]);
        if (!job) throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: "manager_referral_presentation_reserved",
          policyGeneration: txPolicy.generation,
          details: {
            transition: "pending->presenting",
            presentation: "native",
            version: reserved.version,
            jobId: job.id,
            nativeOperationId: operationId,
            nativeType,
            note: parsed.note,
          },
        });
        return {
          hop: reserved,
          outboxId: null as string | null,
          replay: false,
          presentationJobId: job.id,
          committedPresentation: true,
        };
      }

      const req = parsed.humanRequest as Record<string, unknown>;
      const [issue] = await tx
        .select({
          id: issues.id,
          companyId: issues.companyId,
          executionState: issues.executionState,
        })
        .from(issues)
        .where(and(eq(issues.id, input.issueId), eq(issues.companyId, input.companyId)));
      if (!issue) throw escalationError(404, "issue_not_found", "Issue not found");
      const [addresseeUser] = await tx
        .select({ id: companyMemberships.principalId })
        .from(companyMemberships)
        .where(
          and(
            eq(companyMemberships.principalId, String(req.addresseeUserId ?? "")),
            eq(companyMemberships.principalType, "user"),
            eq(companyMemberships.companyId, input.companyId),
            eq(companyMemberships.status, "active"),
          ),
        );
      if (!addresseeUser) {
        await auditTx({
          companyId: input.companyId,
          issueId: input.issueId,
          hopId: locked.id,
          actorType: "agent",
          actorId: actorAgentId,
          action: "manager_decision_denied",
          reason: "invalid_interaction",
          policyGeneration: txPolicy.generation,
        });
        throw escalationError(400, "invalid_interaction", "Supply one valid interaction kind and at most one addressee.");
      }
      if (locked.targetRevisionId) {
        const execution = issue.executionState && typeof issue.executionState === "object"
          ? issue.executionState as Record<string, unknown>
          : {};
        const currentTarget = execution.targetRevisionId ?? execution.artifactRevisionId;
        const payload = req.payload as Record<string, unknown> | undefined;
        const target = payload && typeof payload === "object" ? payload.target as Record<string, unknown> | undefined : undefined;
        if (
          (typeof currentTarget === "string" && currentTarget !== locked.targetRevisionId)
          || req.kind !== "request_confirmation"
          || target?.revisionId !== locked.targetRevisionId
          || (target?.issueId && target.issueId !== input.issueId)
        ) {
          await auditTx({
            companyId: input.companyId,
            issueId: input.issueId,
            hopId: locked.id,
            actorType: "agent",
            actorId: actorAgentId,
            action: "manager_decision_denied",
            reason: "stale_review",
            policyGeneration: txPolicy.generation,
          });
          throw escalationError(409, "stale_review", "Reload the current review and target revision.");
        }
      }
      const { addresseeAgentId: _forbiddenAgentAddressee, ...humanInput } = req;
      const interaction = await issueThreadInteractionService(txDb).create(
        issue,
        {
          ...humanInput,
          addresseeUserId: String(req.addresseeUserId),
        } as never,
        {
          agentId: actorAgentId,
          runId: input.actorRunId,
          source: "escalation_present",
        },
        { supersedePendingSiblingInteractions: false },
      );
      const [updated] = await tx
        .update(escalationHops)
        .set({
          status: "presented",
          presentation: "ordinary",
          humanRequest: req,
          version: locked.version + 1,
          decisionKey: parsed.idempotencyKey,
          decisionFingerprint,
          decisionNote: parsed.note,
          resolvedByAgentId: actorAgentId,
          resolvedAt: now,
          successorInteractionId: interaction.id,
          updatedAt: now,
        })
        .where(and(
          eq(escalationHops.id, locked.id),
          eq(escalationHops.status, "pending"),
          eq(escalationHops.version, locked.version),
          eq(escalationHops.presenting, false),
        ))
        .returning();
      if (!updated) throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      await auditTx({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: locked.id,
        actorType: "agent",
        actorId: actorAgentId,
        action: "manager_referral_presented_ordinary",
        policyGeneration: txPolicy.generation,
        details: {
          transition: "pending->presented",
          presentation: "ordinary",
          version: updated.version,
          successorInteractionId: interaction.id,
          addresseeUserId: req.addresseeUserId,
          kind: req.kind,
          requestedResolverPolicy: req.resolverPolicy ?? null,
          effectiveResolverPolicy: interaction.effectiveResolverPolicy,
          note: parsed.note,
        },
      });
      return {
        hop: { ...updated, successorId: interaction.id },
        outboxId: null as string | null,
        replay: false,
        presentationJobId: null as string | null,
        committedPresentation: false,
      };
    }).catch((error) => {
      if (error instanceof Error && "status" in error) throw error;
      const code = (error as { code?: string } | null)?.code;
      if (code === "23505") {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      throw error;
    });
    if (outcome.outboxId && !outcome.replay) await deliverOutboxEvent(outcome.outboxId);
    if (outcome.committedPresentation && outcome.presentationJobId) {
      const dispatched = await dispatchPresentationJob(outcome.presentationJobId);
      const latest = await db.select().from(escalationHops).where(eq(escalationHops.id, rawHop.id)).then((rows) => rows[0]!);
      if (dispatched.status === "quarantined") {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      if (latest.status === "presented") {
        return { status: 200, body: decisionReceipt(latest), replayed: false, outboxId: null, presentationJobId: outcome.presentationJobId };
      }
      return {
        status: 202,
        body: decisionReceipt(latest),
        presenting: true,
        replayed: false,
        outboxId: null,
        presentationJobId: outcome.presentationJobId,
      };
    }
    const latest = await db.select().from(escalationHops).where(eq(escalationHops.id, rawHop.id)).then((rows) => rows[0]!);
    if (outcome.replay) {
      return {
        status: latest.status === "pending" && latest.presenting ? 202 : 200,
        body: decisionReceipt(latest),
        replayed: true,
        outboxId: null,
      };
    }
    return { status: 200, body: decisionReceipt(latest), replayed: false, outboxId: outcome.outboxId ?? null };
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
      if (locked.status !== "pending" || locked.presenting) {
        throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      }
      const now = nowFn();
      const [updated] = await tx
        .update(escalationHops)
        .set({ status: "withdrawn", version: locked.version + 1, updatedAt: now, resolvedAt: now })
        .where(and(
          eq(escalationHops.id, locked.id),
          eq(escalationHops.status, "pending"),
          eq(escalationHops.presenting, false),
        ))
        .returning();
      if (!updated) throw escalationError(409, "stale_review", "Reload the current review and target revision.");
      if (locked.nativeReference) {
        const job = await tx
          .select()
          .from(escalationPresentationJobs)
          .where(eq(escalationPresentationJobs.hopId, locked.id))
          .then((rows) => rows[0]);
        const adapter = adapterFor(nativeReferenceRecord(locked));
        if (job && adapter.revoke) {
          try {
            await adapter.revoke({ hop: locked, job }, "withdrawn");
          } catch (error) {
            await policyService.logAudit({
              companyId: input.companyId,
              issueId: input.issueId,
              hopId: locked.id,
              actorType: "user",
              actorId: input.actorUserId,
              action: "manager_referral_revoke_failed",
              reason: "withdrawn",
              details: { jobId: job.id, message: error instanceof Error ? error.message.slice(0, 240) : "revoke_failed" },
            }, tx);
          }
        }
      }
      await policyService.logAudit({
        companyId: input.companyId,
        issueId: input.issueId,
        hopId: locked.id,
        actorType: "user",
        actorId: input.actorUserId,
        action: "manager_review_withdrawn",
        policyGeneration: locked.policyGeneration,
        details: { transition: "pending->withdrawn", version: updated.version },
      }, tx);
      return updated!;
    });
  }

  async function processPendingPresentations(companyId: string) {
    const now = nowFn();
    const rows = await db
      .select({ id: escalationPresentationJobs.id })
      .from(escalationPresentationJobs)
      .where(and(
        eq(escalationPresentationJobs.companyId, companyId),
        inArray(escalationPresentationJobs.status, ["pending", "dispatched"]),
        sql`(${escalationPresentationJobs.leaseExpiresAt} IS NULL OR ${escalationPresentationJobs.leaseExpiresAt} <= ${now})`,
      ))
      .orderBy(asc(escalationPresentationJobs.createdAt))
      .limit(100);
    const results = [];
    for (const row of rows) results.push(await dispatchPresentationJob(row.id));
    return results;
  }

  return {
    createManagerReview,
    stageProtectedReferral,
    decide,
    dispatchPresentationJob,
    reconcilePresentationReceipt,
    processPendingPresentations,
    deliverOutboxEvent,
    processPendingOutbox,
    listManagerReviewHops,
    withdrawHop,
  };
}

/**
 * Event-driven escalation drain. No timer or idle poll: callers notify once
 * after a committed state change, and concurrent notifications coalesce per
 * company while durable row claims serialize actual delivery.
 */
export function escalationOutboxWorker(
  db: Db,
  options: EscalationRoutingOptions = {},
) {
  const routing = escalationRoutingService(db, options);
  const inflight = new Map<string, Promise<void>>();
  const stopped = { value: false };
  function notify(companyId: string) {
    if (stopped.value || inflight.has(companyId)) return inflight.get(companyId);
    const run = Promise.resolve()
      .then(async () => {
        await routing.processPendingPresentations(companyId);
        await routing.processPendingOutbox(companyId);
      })
      .catch(() => undefined)
      .finally(() => {
        inflight.delete(companyId);
      });
    inflight.set(companyId, run);
    return run;
  }
  return {
    routing,
    notify,
    async drain(companyId: string) {
      await routing.processPendingPresentations(companyId);
      await routing.processPendingOutbox(companyId);
    },
    stop() {
      stopped.value = true;
    },
  };
}
