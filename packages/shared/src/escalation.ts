import { z } from "zod";
import { createIssueThreadInteractionSchema } from "./validators/issue.js";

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

const createOptions = createIssueThreadInteractionSchema.options as unknown as Array<
  z.ZodObject<z.ZodRawShape>
>;
function strictCreationOption(kind: string) {
  const option = createOptions.find((candidate) => {
    const kindSchema = candidate.shape.kind as z.ZodLiteral<string> | undefined;
    return kindSchema?.value === kind;
  });
  if (!option) throw new Error(`Missing canonical interaction variant: ${kind}`);
  return option.strict();
}

/** Closed allowlist for ordinary human presentation from a manager review. */
export const managerHumanRequestSchema = z
  .union([
    strictCreationOption("ask_user_questions"),
    strictCreationOption("request_confirmation"),
  ])
  .superRefine((value, ctx) => {
    const record = value as Record<string, unknown>;
    if (record.addresseeAgentId) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["addresseeAgentId"], message: "Ordinary presentation must address a human" });
    }
    if (record.kind === "ask_user_questions" && record.resolverPolicy !== undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["resolverPolicy"], message: "ask_user_questions must omit resolverPolicy" });
    }
    if (record.kind === "request_confirmation" && record.resolverPolicy !== "human_only" && record.resolverPolicy !== "board_only") {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["resolverPolicy"], message: "request_confirmation requires explicit human_only" });
    }
    if (typeof record.addresseeUserId !== "string" || !record.addresseeUserId.trim()) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["addresseeUserId"], message: "Ordinary presentation requires one explicit authorized user" });
    }
  });

export const managerDecisionSchema = z
  .union([
    z.object({ ...managerDecisionCommon, decision: z.literal("answer") }).strict(),
    z.object({ ...managerDecisionCommon, decision: z.literal("return") }).strict(),
    z.object({ ...managerDecisionCommon, decision: z.literal("forward") }).strict(),
    z
      .object({
        ...managerDecisionCommon,
        decision: z.literal("present"),
        presentation: z.literal("ordinary"),
        humanRequest: managerHumanRequestSchema,
      })
      .strict(),
    z
      .object({
        ...managerDecisionCommon,
        decision: z.literal("present"),
        presentation: z.literal("native"),
      })
      .strict(),
  ]);

export type ManagerDecisionInput = z.infer<typeof managerDecisionSchema>;
