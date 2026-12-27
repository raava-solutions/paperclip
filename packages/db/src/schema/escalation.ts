import { sql } from "drizzle-orm";
import { boolean, check, index, integer, jsonb, pgTable, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";
import { agents } from "./agents.js";
import { companies } from "./companies.js";
import { issues } from "./issues.js";

export const escalationPolicies = pgTable(
  "escalation_policies",
  {
    companyId: uuid("company_id").primaryKey().references(() => companies.id, { onDelete: "cascade" }),
    mode: text("mode").$type<"legacy" | "observe" | "enforce">().notNull().default("legacy"),
    executiveAgentId: uuid("executive_agent_id").references(() => agents.id, { onDelete: "set null" }),
    leadAgentIds: jsonb("lead_agent_ids").$type<string[]>().notNull().default([]),
    mineDefault: text("mine_default").$type<"participated" | "action">().notNull().default("participated"),
    generation: integer("generation").notNull().default(0),
    updatedByUserId: text("updated_by_user_id"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => ({
    modeCheck: check(
      "escalation_policies_mode_check",
      sql`${table.mode} in ('legacy', 'observe', 'enforce')`,
    ),
    mineDefaultCheck: check(
      "escalation_policies_mine_default_check",
      sql`${table.mineDefault} in ('participated', 'action')`,
    ),
    generationCheck: check("escalation_policies_generation_check", sql`${table.generation} >= 0`),
  }),
);

export const escalationHops = pgTable(
  "escalation_hops",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    companyId: uuid("company_id").notNull().references(() => companies.id, { onDelete: "cascade" }),
    issueId: uuid("issue_id").notNull().references(() => issues.id, { onDelete: "cascade" }),
    kind: text("kind").$type<"manager_review">().notNull().default("manager_review"),
    status: text("status")
      .$type<"pending" | "answered" | "returned" | "forwarded" | "presented" | "withdrawn" | "stale">()
      .notNull()
      .default("pending"),
    version: integer("version").notNull().default(1),
    purpose: text("purpose").$type<"advice" | "human_referral">().notNull(),
    prompt: text("prompt").notNull(),
    targetRevisionId: text("target_revision_id"),
    originalCreatorAgentId: uuid("original_creator_agent_id").notNull().references(() => agents.id),
    originSenderAgentId: uuid("origin_sender_agent_id").notNull().references(() => agents.id),
    senderAgentId: uuid("sender_agent_id").notNull().references(() => agents.id),
    addresseeAgentId: uuid("addressee_agent_id").notNull().references(() => agents.id),
    predecessorId: uuid("predecessor_id"),
    successorId: uuid("successor_id"),
    policyGeneration: integer("policy_generation").notNull(),
    routeSnapshot: jsonb("route_snapshot").$type<Record<string, unknown>>().notNull().default({}),
    workAuthorAgentIds: jsonb("work_author_agent_ids").$type<string[]>().notNull().default([]),
    presentation: text("presentation").$type<"ordinary" | "native" | null>(),
    humanRequest: jsonb("human_request").$type<Record<string, unknown> | null>(),
    nativeReference: jsonb("native_reference").$type<Record<string, unknown> | null>(),
    successorInteractionId: uuid("successor_interaction_id"),
    idempotencyKey: text("idempotency_key"),
    requestFingerprint: text("request_fingerprint").notNull(),
    decisionKey: text("decision_key"),
    decisionFingerprint: text("decision_fingerprint"),
    decisionNote: text("decision_note"),
    resolvedByAgentId: uuid("resolved_by_agent_id").references(() => agents.id),
    presenting: boolean("presenting").notNull().default(false),
    outboxEventId: uuid("outbox_event_id"),
    resolvedAt: timestamp("resolved_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => ({
    companyIssueIdx: index("escalation_hops_company_issue_idx").on(table.companyId, table.issueId, table.createdAt),
    companyAddresseeStateIdx: index("escalation_hops_company_addressee_state_idx").on(
      table.companyId,
      table.addresseeAgentId,
      table.status,
      table.issueId,
    ),
    predecessorUq: uniqueIndex("escalation_hops_predecessor_uq")
      .on(table.predecessorId)
      .where(sql`${table.predecessorId} IS NOT NULL`),
    requestKeyUq: uniqueIndex("escalation_hops_request_key_uq")
      .on(table.companyId, table.issueId, table.originSenderAgentId, table.idempotencyKey)
      .where(sql`${table.idempotencyKey} IS NOT NULL`),
    statusCheck: check(
      "escalation_hops_status_check",
      sql`${table.status} in ('pending', 'answered', 'returned', 'forwarded', 'presented', 'withdrawn', 'stale')`,
    ),
    versionCheck: check("escalation_hops_version_check", sql`${table.version} >= 1`),
  }),
);

export const escalationPresentationJobs = pgTable(
  "escalation_presentation_jobs",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    companyId: uuid("company_id").notNull().references(() => companies.id, { onDelete: "cascade" }),
    issueId: uuid("issue_id").notNull().references(() => issues.id, { onDelete: "cascade" }),
    hopId: uuid("hop_id").notNull().references(() => escalationHops.id, { onDelete: "cascade" }),
    operationId: text("operation_id").notNull(),
    nativeType: text("native_type").notNull(),
    status: text("status")
      .$type<"pending" | "dispatched" | "acknowledged" | "quarantined">()
      .notNull()
      .default("pending"),
    attempts: integer("attempts").notNull().default(0),
    leaseExpiresAt: timestamp("lease_expires_at", { withTimezone: true }),
    receipt: jsonb("receipt").$type<Record<string, unknown> | null>(),
    lastError: text("last_error"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => ({
    hopUq: uniqueIndex("escalation_presentation_jobs_hop_uq").on(table.hopId),
    operationUq: uniqueIndex("escalation_presentation_jobs_operation_uq")
      .on(table.companyId, table.operationId)
      .where(sql`${table.operationId} IS NOT NULL`),
    statusCheck: check(
      "escalation_presentation_jobs_status_check",
      sql`${table.status} in ('pending', 'dispatched', 'acknowledged', 'quarantined')`,
    ),
    attemptsCheck: check("escalation_presentation_jobs_attempts_check", sql`${table.attempts} >= 0`),
  }),
);

export const escalationOutboxEvents = pgTable(
  "escalation_outbox_events",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    companyId: uuid("company_id").notNull().references(() => companies.id, { onDelete: "cascade" }),
    issueId: uuid("issue_id").notNull().references(() => issues.id, { onDelete: "cascade" }),
    hopId: uuid("hop_id").references(() => escalationHops.id, { onDelete: "cascade" }),
    eventType: text("event_type").notNull(),
    dedupeKey: text("dedupe_key").notNull(),
    payload: jsonb("payload").$type<Record<string, unknown>>().notNull().default({}),
    status: text("status").$type<"pending" | "dispatching" | "delivered" | "failed">().notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    claimedAt: timestamp("claimed_at", { withTimezone: true }),
    nextAttemptAt: timestamp("next_attempt_at", { withTimezone: true }).notNull().defaultNow(),
    lastError: text("last_error"),
    deliveredAt: timestamp("delivered_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => ({
    dedupeUq: uniqueIndex("escalation_outbox_events_dedupe_uq").on(table.dedupeKey),
    pendingIdx: index("escalation_outbox_events_pending_idx").on(table.companyId, table.status, table.createdAt),
  }),
);

export const escalationAuditLog = pgTable(
  "escalation_audit_log",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    companyId: uuid("company_id").notNull().references(() => companies.id, { onDelete: "cascade" }),
    issueId: uuid("issue_id").references(() => issues.id, { onDelete: "set null" }),
    hopId: uuid("hop_id").references(() => escalationHops.id, { onDelete: "set null" }),
    actorType: text("actor_type").notNull(),
    actorId: text("actor_id"),
    action: text("action").notNull(),
    reason: text("reason"),
    details: jsonb("details").$type<Record<string, unknown>>().notNull().default({}),
    policyGeneration: integer("policy_generation"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => ({
    companyCreatedIdx: index("escalation_audit_log_company_created_idx").on(table.companyId, table.createdAt),
    hopIdx: index("escalation_audit_log_hop_idx").on(table.hopId),
  }),
);
