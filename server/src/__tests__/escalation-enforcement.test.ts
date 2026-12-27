import { randomUUID } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import request from "supertest";
import { expect, it, vi } from "vitest";
import {
  agents,
  authUsers,
  escalationAuditLog,
  escalationHops,
  escalationOutboxEvents,
  escalationPolicies,
  heartbeatRuns,
  issueThreadInteractions,
  issues,
} from "@paperclipai/db";
import { escalationPolicyRoutes } from "../routes/escalation-policy.js";
import { issueRoutes } from "../routes/issues.js";
import { escalationPolicyService } from "../services/escalation-policy.js";
import { escalationRoutingService } from "../services/escalation-routing.js";
import { describeEmbeddedPostgres, routeApp, seedCompanyWithBoardAccess, useEmbeddedPostgres } from "./helpers/route-test-harness.js";

describeEmbeddedPostgres("escalation policy, manager routing and Mine views", () => {
  const ctx = useEmbeddedPostgres("escalation-enforcement-");

  async function seed(name: string) {
    const fixture = await seedCompanyWithBoardAccess(ctx.db, name);
    await ctx.db.insert(authUsers).values({
      id: fixture.userId,
      name: "Escalation owner",
      email: `owner-${randomUUID()}@example.test`,
      emailVerified: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    }).onConflictDoNothing();
    const [executive, lead, specialist] = await Promise.all([
      addAgent(fixture.companyId, "executive"),
      addAgent(fixture.companyId, "lead"),
      addAgent(fixture.companyId, "specialist"),
    ]);
    await ctx.db.update(agents).set({ reportsTo: executive.id }).where(eq(agents.id, lead.id));
    await ctx.db.update(agents).set({ reportsTo: lead.id }).where(eq(agents.id, specialist.id));
    const [issue] = await ctx.db.insert(issues).values({
      companyId: fixture.companyId,
      title: "Escalation request",
      status: "todo",
      createdByAgentId: specialist.id,
      assigneeAgentId: specialist.id,
      responsibleUserId: fixture.userId,
    }).returning();
    return { ...fixture, executive, lead, specialist, issue: issue! };
  }

  async function addAgent(companyId: string, name: string) {
    const [agent] = await ctx.db.insert(agents).values({
      companyId,
      name: `${name} ${randomUUID()}`,
      adapterType: "process",
      status: "active",
      lifecycleState: "ready",
      harnessVerifiedDigest: "v2:hmac-sha256:" + "a".repeat(64),
      metadata: { adapterAuthAvailable: true },
      role: "engineer",
    }).returning();
    return agent!;
  }

  function appFor(userId: string, companyId: string) {
    return routeApp(ctx.db, {
      type: "board",
      source: "session",
      userId,
      companyIds: [companyId],
      memberships: [{ companyId, membershipRole: "owner", status: "active" }],
      isInstanceAdmin: false,
    }, escalationPolicyRoutes, (_db, _storage) => issueRoutes(_db, {} as never, {}) as never);
  }

  it("protects escalation policy with human admin authority, strong ETag and readiness checks", async () => {
    const f = await seed("Policy admin");
    const app = appFor(f.userId, f.companyId);
    const get = await request(app).get(`/api/companies/${f.companyId}/escalation-policy`).expect(200);
    expect(get.headers.etag).toBe("\"0\"");
    expect(get.body).toEqual({ version: 1, mode: "legacy", executiveAgentId: null, leadAgentIds: [], mineDefault: "participated" });
    const missingPrecondition = await request(app).put(`/api/companies/${f.companyId}/escalation-policy`).send({
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "participated",
    }).expect(428);
    expect(missingPrecondition.body.code).toBe("precondition_required");
    const invalidTopology = await request(app).put(`/api/companies/${f.companyId}/escalation-policy`).set("If-Match", "\"0\"").send({
      version: 1, mode: "enforce", executiveAgentId: f.lead.id, leadAgentIds: [f.lead.id], mineDefault: "participated",
    }).expect(422);
    expect(invalidTopology.body.code).toBe("invalid_topology");
    const updated = await request(app).put(`/api/companies/${f.companyId}/escalation-policy`).set("If-Match", "\"0\"").send({
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }).expect(200);
    expect(updated.headers.etag).toBe("\"1\"");
    expect(updated.body.mode).toBe("enforce");
    const stale = await request(app).put(`/api/companies/${f.companyId}/escalation-policy`).set("If-Match", "\"0\"").send({
      version: 1, mode: "observe", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "participated",
    }).expect(412);
    expect(stale.body.code).toBe("stale_escalation_policy");
    const stored = await ctx.db.select().from(escalationPolicies).where(eq(escalationPolicies.companyId, f.companyId));
    expect(stored[0]).toMatchObject({ mode: "enforce", generation: 1, updatedByUserId: f.userId });
    const audits = await ctx.db.select().from(escalationAuditLog).where(eq(escalationAuditLog.companyId, f.companyId));
    expect(audits.filter((row) => row.action === "escalation_policy_updated")).toHaveLength(1);
  });

  it("rejects agent principals even when they hold the admin permission or act as the owner", async () => {
    const f = await seed("Policy agents");
    const agentApp = routeApp(ctx.db, {
      type: "agent",
      source: "agent_key",
      agentId: f.executive.id,
      companyId: f.companyId,
      companyIds: [f.companyId],
      userId: f.userId,
      memberships: [{ companyId: f.companyId, membershipRole: "owner", status: "active" }],
      isInstanceAdmin: false,
    } as never, escalationPolicyRoutes);
    const rejected = await request(agentApp).get(`/api/companies/${f.companyId}/escalation-policy`).expect(403);
    expect(rejected.body.code).toBe("escalation_policy_admin_required");
  });

  it("routes manager reviews by topology, enforces resolver and idempotency, and fails closed after policy change", async () => {
    const f = await seed("Manager routing");
    await escalationPolicyService(ctx.db).update(f.companyId, {
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }, { expectedGeneration: 0, updatedByUserId: f.userId });
    const wakeup = vi.fn(async () => ({ id: "wake" }));
    const routing = escalationRoutingService(ctx.db, { wakeup });
    const review = await routing.createManagerReview({
      companyId: f.companyId,
      issueId: f.issue.id,
      actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review",
        resolverPolicy: "designated_manager",
        addresseeAgentId: f.lead.id,
        idempotencyKey: "review-1",
        continuationPolicy: "wake_assignee",
        payload: { version: 1, purpose: "advice", prompt: "Which draft should I revise?" },
      },
    });
    expect(review.status).toBe(201);
    const hop = review.body;
    expect(hop).toMatchObject({ status: "pending", addresseeAgentId: f.lead.id });
    const [storedFirstHop] = await ctx.db.select().from(escalationHops).where(eq(escalationHops.id, hop.id));
    expect(storedFirstHop!.originalCreatorAgentId).toBe(f.specialist.id);
    const replay = await routing.createManagerReview({
      companyId: f.companyId,
      issueId: f.issue.id,
      actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id, idempotencyKey: "review-1",
        continuationPolicy: "wake_assignee", payload: { version: 1, purpose: "advice", prompt: "Which draft should I revise?" },
      },
    });
    expect(replay.body.id).toBe(hop.id);
    expect(await ctx.db.select().from(escalationHops)).toHaveLength(1);
    const denied = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: hop.id,
      actorAgentId: f.executive.id, actorRunId: randomUUID(),
      body: { version: hop.version, idempotencyKey: "decision-denied", decision: "answer", note: "Not mine" },
    }).catch((error) => error);
    expect(denied.status).toBe(403);
    expect(denied.details.code).toBe("resolver_forbidden");
    const answered = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: hop.id,
      actorAgentId: f.lead.id, actorRunId: randomUUID(),
      body: { version: hop.version, idempotencyKey: "decision-1", decision: "answer", note: "Revise section 2" },
    });
    expect(answered.status).toBe(200);
    expect(answered.body.status).toBe("answered");
    await routing.processPendingOutbox(f.companyId);
    expect(wakeup).toHaveBeenCalledTimes(2);
    const outbox = await ctx.db.select().from(escalationOutboxEvents).where(eq(escalationOutboxEvents.companyId, f.companyId));
    expect(outbox.filter((row) => row.status === "delivered")).toHaveLength(2);

    const forwardHop = (await routing.createManagerReview({
      companyId: f.companyId, issueId: f.issue.id, actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id, idempotencyKey: "review-2",
        continuationPolicy: "wake_assignee", payload: { version: 1, purpose: "human_referral", prompt: "Ask the executive" },
      },
    })).body;
    const forwarded = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: forwardHop.id,
      actorAgentId: f.lead.id, actorRunId: randomUUID(),
      body: { version: forwardHop.version, idempotencyKey: "decision-2", decision: "forward", note: "Needs executive" },
    });
    expect(forwarded.status).toBe(200);
    const [forwardedRow] = await ctx.db.select().from(escalationHops).where(eq(escalationHops.id, forwarded.body.successorId));
    expect(forwardedRow!.addresseeAgentId).toBe(f.executive.id);
    const presentedHop = (await routing.createManagerReview({
      companyId: f.companyId, issueId: f.issue.id, actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id, idempotencyKey: "review-3",
        continuationPolicy: "wake_assignee", payload: { version: 1, purpose: "human_referral", prompt: "Ask a human" },
      },
    })).body;
    const leadForward = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: presentedHop.id,
      actorAgentId: f.lead.id, actorRunId: randomUUID(),
      body: { version: presentedHop.version, idempotencyKey: "decision-3", decision: "forward", note: "Present" },
    });
    const [execHop] = await ctx.db.select().from(escalationHops).where(eq(escalationHops.id, leadForward.body.successorId));
    const presented = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: execHop.id,
      actorAgentId: f.executive.id, actorRunId: randomUUID(),
      body: {
        version: execHop!.version, idempotencyKey: "decision-4", decision: "present", presentation: "ordinary", note: "Present to owner",
        humanRequest: {
          kind: "ask_user_questions", addresseeUserId: f.userId, continuationPolicy: "wake_assignee",
          payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] },
        },
      },
    });
    expect(presented.status).toBe(200);
    expect(presented.body.status).toBe("presented");
    const humanInteractions = await ctx.db.select().from(issueThreadInteractions).where(eq(issueThreadInteractions.issueId, f.issue.id));
    expect(humanInteractions).toHaveLength(1);
    expect(humanInteractions[0]).toMatchObject({ effectiveResolverPolicy: "human_only", addresseeUserId: f.userId });

    const pendingHop = (await routing.createManagerReview({
      companyId: f.companyId, issueId: f.issue.id, actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id, idempotencyKey: "review-4",
        continuationPolicy: "wake_assignee", payload: { version: 1, purpose: "advice", prompt: "Before policy change" },
      },
    })).body;
    await escalationPolicyService(ctx.db).update(f.companyId, {
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }, { expectedGeneration: 1, updatedByUserId: f.userId });
    const stale = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: pendingHop.id,
      actorAgentId: f.lead.id, actorRunId: randomUUID(),
      body: { version: pendingHop.version, idempotencyKey: "decision-stale", decision: "answer", note: "Too late" },
    }).catch((error) => error);
    expect(stale.status).toBe(409);
    expect(stale.details.code).toBe("stale_review");
    const [storedHop] = await ctx.db.select().from(escalationHops).where(eq(escalationHops.id, pendingHop.id));
    expect(storedHop!.status).toBe("stale");
  });

  it("serves Mine action, observing, all and participated views with default policy and outage 503", async () => {
    const f = await seed("Mine escalation");
    const app = appFor(f.userId, f.companyId);
    const observed = await ctx.db.insert(issues).values({
      companyId: f.companyId, title: "Observed task", status: "todo", createdByUserId: f.userId, assigneeAgentId: f.lead.id,
    }).returning();
    const action = await ctx.db.insert(issues).values({
      companyId: f.companyId, title: "Waiting on owner", status: "todo", createdByUserId: f.executive.id, assigneeAgentId: f.executive.id,
    }).returning();
    await ctx.db.insert(issueThreadInteractions).values({
      companyId: f.companyId, issueId: action[0]!.id, kind: "ask_user_questions", status: "pending",
      requestedResolverPolicy: "human_only", effectiveResolverPolicy: "human_only",
      addresseeUserId: f.userId, payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] } as never,
    });
    const actionView = await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).query({ view: "action" }).expect(200);
    expect(actionView.body.issues.map((row: { id: string }) => row.id)).toEqual([action[0]!.id]);
    expect(actionView.body.attentionByIssueId[action[0]!.id]).toEqual({ state: "action", reasons: ["response"] });
    const observing = await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).query({ view: "observing" }).expect(200);
    expect(observing.body.issues.map((row: { id: string }) => row.id)).toContain(observed[0]!.id);
    expect(observing.body.issues.map((row: { id: string }) => row.id)).not.toContain(action[0]!.id);
    expect(observing.body.attentionByIssueId[observed[0]!.id]).toEqual({ state: "observing", reasons: ["participation"] });
    const all = await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).query({ view: "all" }).expect(200);
    expect(all.body.issues.map((row: { id: string }) => row.id)).toEqual(expect.arrayContaining([action[0]!.id, observed[0]!.id]));
    await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).query({ view: "bogus" }).expect(400);
    await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).query({ view: "action", extra: "1" }).expect(400);
    await escalationPolicyService(ctx.db).update(f.companyId, {
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }, { expectedGeneration: 0, updatedByUserId: f.userId });
    const defaultView = await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).expect(200);
    expect(defaultView.body.view).toBe("action");
    await ctx.db.execute(sql`ALTER TABLE approvals RENAME TO approvals_offline`);
    try {
      const outage = await request(app).get(`/api/companies/${f.companyId}/inbox/mine`).expect(503);
      expect(outage.body.code).toBe("attention_unavailable");
      expect(outage.body.nativeApprovalsUrl).toBe("/approvals");
    } finally {
      await ctx.db.execute(sql`ALTER TABLE approvals_offline RENAME TO approvals`);
    }
  });

  function agentAppFor(agentId: string, companyId: string, runId: string, source = "agent_key") {
    return routeApp(ctx.db, {
      type: "agent",
      source,
      agentId,
      runId,
      companyId,
      companyIds: [companyId],
    } as never, escalationPolicyRoutes, (_db, _storage) => issueRoutes(_db, {} as never, {}) as never);
  }

  it("enforces ordinary human routing, invalid decisions and role permissions at the REST boundary", async () => {
    const f = await seed("REST enforcement");
    await ctx.db.insert(authUsers).values({
      id: f.userId, name: "Authorized human", email: `${f.userId}@example.test`, createdAt: new Date(), updatedAt: new Date(),
    }).onConflictDoNothing();
    await escalationPolicyService(ctx.db).update(f.companyId, {
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }, { expectedGeneration: 0, updatedByUserId: f.userId });
    const runFor = async (agentId: string) => {
      const [run] = await ctx.db.insert(heartbeatRuns).values({
        companyId: f.companyId, agentId, status: "running", invocationSource: "on_demand",
      }).returning();
      return run!.id;
    };
    const specialist = agentAppFor(f.specialist.id, f.companyId, await runFor(f.specialist.id));
    const lead = agentAppFor(f.lead.id, f.companyId, await runFor(f.lead.id));
    const executive = agentAppFor(f.executive.id, f.companyId, await runFor(f.executive.id));
    const board = appFor(f.userId, f.companyId);

    const explicitHumanOnly = await request(specialist).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "ask_user_questions", resolverPolicy: "human_only", addresseeUserId: f.userId,
      continuationPolicy: "wake_assignee",
      payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] },
    }).expect(400);
    expect(explicitHumanOnly.body.code).toBe("invalid_interaction");
    const lowerTierHuman = await request(specialist).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "ask_user_questions", addresseeUserId: f.userId, continuationPolicy: "wake_assignee",
      payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] },
    }).expect(403);
    expect(lowerTierHuman.body.code).toBe("human_route_forbidden");
    const skippedHop = await request(specialist).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "ask_user_questions", addresseeAgentId: f.lead.id, continuationPolicy: "wake_assignee",
      payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] },
    }).expect(403);
    expect(skippedHop.body.code).toBe("manager_route_required");
    const bothAddresses = await request(specialist).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "ask_user_questions", addresseeAgentId: f.lead.id, addresseeUserId: f.userId, continuationPolicy: "wake_assignee",
      payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] },
    }).expect(400);
    expect(bothAddresses.body.code).toBe("invalid_interaction");

    const executiveHuman = await request(executive).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "ask_user_questions", continuationPolicy: "wake_assignee",
      payload: { version: 1, questions: [{ id: "q", prompt: "Choose", selectionMode: "single", required: true, options: [{ id: "a", label: "A" }] }] },
    });
    expect(executiveHuman.status).toBe(201);
    expect(executiveHuman.body.addresseeUserId).toBe(f.userId);

    const review = await request(specialist).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id,
      idempotencyKey: "rest-advice", continuationPolicy: "wake_assignee",
      payload: { version: 1, purpose: "advice", prompt: "Which draft?" },
    }).expect(201);
    const peer = agentAppFor(f.executive.id, f.companyId, await runFor(f.executive.id));
    const unauthorized = await request(peer).post(`/api/issues/${f.issue.id}/interactions/${review.body.id}/manager-decision`).send({
      version: 1, idempotencyKey: "bad-1", note: "Not mine", decision: "answer",
    }).expect(403);
    expect(unauthorized.body.code).toBe("resolver_forbidden");
    const humanDecision = await request(board).post(`/api/issues/${f.issue.id}/interactions/${review.body.id}/manager-decision`).send({
      version: 1, idempotencyKey: "bad-2", note: "Human cannot decide", decision: "answer",
    }).expect(403);
    expect(humanDecision.body.code).toBe("resolver_forbidden");
    const extraField = await request(lead).post(`/api/issues/${f.issue.id}/interactions/${review.body.id}/manager-decision`).send({
      version: 1, idempotencyKey: "bad-3", note: "Extra", decision: "answer", approvalTarget: "nope",
    }).expect(400);
    expect(extraField.body.code).toBe("invalid_interaction");
    const answered = await request(lead).post(`/api/issues/${f.issue.id}/interactions/${review.body.id}/manager-decision`).send({
      version: 1, idempotencyKey: "answer-1", note: "Revise draft 17", decision: "answer",
    }).expect(200);
    expect(answered.body.status).toBe("answered");
    const humanCards = await ctx.db.select().from(issueThreadInteractions).where(eq(issueThreadInteractions.issueId, f.issue.id));
    expect(humanCards).toHaveLength(1);
    expect(humanCards[0]!.kind).toBe("ask_user_questions");
    expect(humanCards[0]!.addresseeUserId).toBe(f.userId);

    const referral = await request(specialist).post(`/api/issues/${f.issue.id}/interactions`).send({
      kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id,
      idempotencyKey: "rest-referral", continuationPolicy: "wake_assignee",
      payload: { version: 1, purpose: "human_referral", prompt: "Ask the owner" },
    }).expect(201);
    const forward = await request(lead).post(`/api/issues/${f.issue.id}/interactions/${referral.body.id}/manager-decision`).send({
      version: 1, idempotencyKey: "forward-1", note: "Send to executive", decision: "forward",
    }).expect(200);
    expect(forward.body.status).toBe("forwarded");
    expect(forward.body.successorId).toBeTruthy();
    const missingRequest = await request(executive).post(`/api/issues/${f.issue.id}/interactions/${forward.body.successorId}/manager-decision`).send({
      version: 1, idempotencyKey: "present-bad", note: "No payload", decision: "present", presentation: "ordinary",
    }).expect(400);
    expect(missingRequest.body.code).toBe("invalid_interaction");
    const leadPresent = await request(lead).post(`/api/issues/${f.issue.id}/interactions/${forward.body.successorId}/manager-decision`).send({
      version: 1, idempotencyKey: "present-lead", note: "Lead cannot present", decision: "present", presentation: "ordinary",
      humanRequest: { kind: "request_confirmation", resolverPolicy: "human_only", addresseeUserId: f.userId, payload: { version: 1, prompt: "Proceed?" } },
    }).expect(403);
    expect(leadPresent.body.code).toBe("resolver_forbidden");
  });

  it("reverts policy to legacy without widening pending audiences and requires fresh routing", async () => {
    const f = await seed("Policy rollback");
    const admin = appFor(f.userId, f.companyId);
    await request(admin).put(`/api/companies/${f.companyId}/escalation-policy`).set("If-Match", "\"0\"").send({
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }).expect(200);
    const routing = escalationRoutingService(ctx.db, { wakeup: vi.fn(async () => ({ id: "wake" })) });
    const staleCandidate = await routing.createManagerReview({
      companyId: f.companyId, issueId: f.issue.id, actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id, idempotencyKey: "rollback-1",
        continuationPolicy: "wake_assignee", payload: { version: 1, purpose: "advice", prompt: "Before rollback" },
      },
    });
    const reverted = await request(admin).put(`/api/companies/${f.companyId}/escalation-policy`).set("If-Match", "\"1\"").send({
      version: 1, mode: "legacy", executiveAgentId: null, leadAgentIds: [], mineDefault: "participated",
    }).expect(200);
    expect(reverted.body.mode).toBe("legacy");
    expect(reverted.headers.etag).toBe("\"2\"");
    const [hop] = await ctx.db.select().from(escalationHops).where(eq(escalationHops.id, staleCandidate.body.id));
    expect(hop!.status).toBe("stale");
    const staleDecision = await routing.decide({
      companyId: f.companyId, issueId: f.issue.id, hopId: hop!.id, actorAgentId: f.lead.id, actorRunId: randomUUID(),
      body: { version: hop!.version, idempotencyKey: "rollback-decision", note: "After rollback", decision: "answer" },
    }).catch((error) => error);
    expect(staleDecision.status).toBe(403);
    expect(staleDecision.details.code).toBe("manager_route_required");
    const audit = await ctx.db.select().from(escalationAuditLog).where(eq(escalationAuditLog.companyId, f.companyId));
    expect(audit.filter((row) => row.action === "manager_review_requested")).toHaveLength(1);
    expect(audit.filter((row) => row.action === "answered_by_manager")).toHaveLength(0);
    await request(admin).put(`/api/companies/${f.companyId}/escalation-policy`).set("If-Match", "\"2\"").send({
      version: 1, mode: "enforce", executiveAgentId: f.executive.id, leadAgentIds: [f.lead.id], mineDefault: "action",
    }).expect(200);
    const fresh = await routing.createManagerReview({
      companyId: f.companyId, issueId: f.issue.id, actorAgentId: f.specialist.id,
      body: {
        kind: "manager_review", resolverPolicy: "designated_manager", addresseeAgentId: f.lead.id, idempotencyKey: "rollback-2",
        continuationPolicy: "wake_assignee", payload: { version: 1, purpose: "advice", prompt: "After restore" },
      },
    });
    expect(fresh.status).toBe(201);
  });
})
