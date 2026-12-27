import { Router, type Request } from "express";
import type { Db } from "@paperclipai/db";
import { escalationPolicyDocumentSchema } from "@paperclipai/shared";
import { badRequest, forbidden, HttpError, preconditionFailed, unauthorized } from "../errors.js";
import { accessService, escalationPolicyService, logActivity } from "../services/index.js";
import { assertAuthenticated, assertCompanyAccess, getActorInfo } from "./authz.js";
import { issueReadSqlCondition } from "../services/authorization.js";

function etagFor(generation: number) {
  return `"${generation}"`;
}

function parseIfMatch(header: string | undefined): number | null {
  if (!header) return null;
  const trimmed = header.trim();
  const match = /^"(\d+)"$/.exec(trimmed);
  if (!match) return null;
  const value = Number.parseInt(match[1]!, 10);
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function escalationPolicyRoutes(db: Db) {
  const router = Router();
  const access = accessService(db);
  const policies = escalationPolicyService(db);

  async function assertHumanCompanyAdministrator(req: Request, companyId: string) {
    assertAuthenticated(req);
    assertCompanyAccess(req, companyId);
    if (req.actor.type !== "board" || !req.actor.userId) {
      throw forbidden("Human company administrator authority required", {
        code: "escalation_policy_admin_required",
      });
    }
    if (req.actor.source === "local_implicit") {
      throw unauthorized("A signed-in user is required");
    }
    if (!(await access.canUser(companyId, req.actor.userId, "users:manage_permissions"))) {
      throw forbidden("Human company administrator authority required", {
        code: "escalation_policy_admin_required",
      });
    }
    return req.actor.userId;
  }

  function document(record: Awaited<ReturnType<typeof policies.get>>) {
    return {
      version: 1 as const,
      mode: record.mode,
      executiveAgentId: record.executiveAgentId,
      leadAgentIds: record.leadAgentIds,
      mineDefault: record.mineDefault,
    };
  }

  router.get("/companies/:companyId/escalation-policy", async (req, res) => {
    const companyId = req.params.companyId as string;
    await assertHumanCompanyAdministrator(req, companyId);
    const record = await policies.get(companyId);
    res.setHeader("ETag", etagFor(record.generation));
    res.setHeader("Cache-Control", "private, no-store");
    res.json(document(record));
  });

  router.put("/companies/:companyId/escalation-policy", async (req, res) => {
    const companyId = req.params.companyId as string;
    const userId = await assertHumanCompanyAdministrator(req, companyId);
    const ifMatch = req.header("if-match");
    if (ifMatch === undefined) {
      throw new HttpError(428, "If-Match is required", { code: "precondition_required" });
    }
    const expectedGeneration = parseIfMatch(ifMatch);
    if (expectedGeneration === null) {
      throw preconditionFailed("If-Match does not match the current escalation policy generation", {
        code: "stale_escalation_policy",
      });
    }
    const parsed = escalationPolicyDocumentSchema.strict().safeParse(req.body);
    if (!parsed.success) {
      throw badRequest("Escalation policy shape is invalid", {
        code: "invalid_escalation_policy",
        issues: parsed.error.issues.map((issue) => ({ path: issue.path, message: issue.message })),
      });
    }
    const previous = await policies.get(companyId);
    if (previous.generation !== expectedGeneration) {
      throw preconditionFailed("If-Match does not match the current escalation policy generation", {
        code: "stale_escalation_policy",
        currentGeneration: previous.generation,
      });
    }
    const actor = getActorInfo(req);
    const record = await policies.update(companyId, parsed.data, {
      expectedGeneration,
      updatedByUserId: userId,
      onUpdated: async (tx) => {
        await logActivity(tx as unknown as Db, {
          companyId,
          actorType: actor.actorType,
          actorId: actor.actorId,
          action: "escalation_policy.updated",
          entityType: "escalation_policy",
          entityId: companyId,
          details: {
            previousMode: previous.mode,
            mode: parsed.data.mode,
            mineDefault: parsed.data.mineDefault,
          },
        });
      },
    });
    res.setHeader("ETag", etagFor(record.generation));
    res.setHeader("Cache-Control", "private, no-store");
    res.json(document(record));
  });

  router.get("/companies/:companyId/escalation-policy/repair-queue", async (req, res) => {
    const companyId = req.params.companyId as string;
    await assertHumanCompanyAdministrator(req, companyId);
    const readCondition = await issueReadSqlCondition(db, req.actor);
    res.json(await policies.repairQueue(companyId, readCondition));
  });

  return router;
}
