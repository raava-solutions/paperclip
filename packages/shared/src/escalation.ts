import { z } from "zod";

export const ESCALATION_POLICY_MODES = ["legacy", "observe", "enforce"] as const;
export type EscalationPolicyMode = (typeof ESCALATION_POLICY_MODES)[number];

export const ESCALATION_MINE_DEFAULTS = ["participated", "action"] as const;
export type EscalationMineDefault = (typeof ESCALATION_MINE_DEFAULTS)[number];

export const ESCALATION_MINE_VIEWS = ["action", "observing", "all", "participated"] as const;
export type EscalationMineView = (typeof ESCALATION_MINE_VIEWS)[number];

export const escalationPolicyDocumentSchema = z
  .object({
    version: z.literal(1),
    mode: z.enum(ESCALATION_POLICY_MODES),
    executiveAgentId: z.string().uuid().nullable(),
    leadAgentIds: z.array(z.string().uuid()),
    mineDefault: z.enum(ESCALATION_MINE_DEFAULTS),
  })
  .strict();

export type EscalationPolicyDocument = z.infer<typeof escalationPolicyDocumentSchema>;

export const ESCALATION_MANAGER_REVIEW_PURPOSES = ["advice", "human_referral"] as const;
export type EscalationManagerReviewPurpose = (typeof ESCALATION_MANAGER_REVIEW_PURPOSES)[number];

export const managerReviewPayloadSchema = z
  .object({
    version: z.literal(1),
    purpose: z.enum(ESCALATION_MANAGER_REVIEW_PURPOSES),
    prompt: z.string().trim().min(1).max(1000),
    targetRevisionId: z.string().trim().min(1).max(255).optional(),
  })
  .strict();

export const managerReviewCreateSchema = z
  .object({
    kind: z.literal("manager_review"),
    resolverPolicy: z.literal("designated_manager"),
    addresseeAgentId: z.string().uuid(),
    idempotencyKey: z.string().trim().min(1).max(255),
    continuationPolicy: z.literal("wake_assignee"),
    payload: managerReviewPayloadSchema,
  })
  .strict();

export type ManagerReviewCreateInput = z.infer<typeof managerReviewCreateSchema>;

export const managerDecisionCommon = {
  version: z.number().int().positive(),
  idempotencyKey: z.string().trim().min(1).max(255),
  note: z.string().trim().min(1).max(1000),
};

export const managerDecisionSchema = z
  .union([
    z.object({ ...managerDecisionCommon, decision: z.literal("answer") }).strict(),
    z.object({ ...managerDecisionCommon, decision: z.literal("return") }).strict(),
    z.object({ ...managerDecisionCommon, decision: z.literal("forward") }).strict(),
    z
      .object({
        ...managerDecisionCommon,
        decision: z.literal("present"),
        presentation: z.enum(["ordinary", "native"]),
        humanRequest: z.unknown().optional(),
      })
      .strict(),
  ])
  .superRefine((value, ctx) => {
    if (value.decision !== "present") return;
    if (value.presentation === "ordinary" && value.humanRequest === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["humanRequest"],
        message: "Ordinary presentation requires one humanRequest",
      });
    }
    if (value.presentation === "native" && value.humanRequest !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["humanRequest"],
        message: "Native presentation does not accept a humanRequest",
      });
    }
  });

export type ManagerDecisionInput = z.infer<typeof managerDecisionSchema>;
