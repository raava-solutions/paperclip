CREATE TABLE "escalation_audit_log" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"company_id" uuid NOT NULL,
	"issue_id" uuid,
	"hop_id" uuid,
	"actor_type" text NOT NULL,
	"actor_id" text,
	"action" text NOT NULL,
	"reason" text,
	"details" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"policy_generation" integer,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "escalation_hops" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"company_id" uuid NOT NULL,
	"issue_id" uuid NOT NULL,
	"kind" text DEFAULT 'manager_review' NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"purpose" text NOT NULL,
	"prompt" text NOT NULL,
	"target_revision_id" text,
	"original_creator_agent_id" uuid NOT NULL,
	"origin_sender_agent_id" uuid NOT NULL,
	"sender_agent_id" uuid NOT NULL,
	"addressee_agent_id" uuid NOT NULL,
	"predecessor_id" uuid,
	"successor_id" uuid,
	"policy_generation" integer NOT NULL,
	"route_snapshot" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"work_author_agent_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"presentation" text,
	"human_request" jsonb,
	"native_reference" jsonb,
	"successor_interaction_id" uuid,
	"idempotency_key" text,
	"request_fingerprint" text NOT NULL,
	"decision_key" text,
	"decision_fingerprint" text,
	"decision_note" text,
	"resolved_by_agent_id" uuid,
	"presenting" boolean DEFAULT false NOT NULL,
	"outbox_event_id" uuid,
	"resolved_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "escalation_hops_status_check" CHECK ("escalation_hops"."status" in ('pending', 'answered', 'returned', 'forwarded', 'presented', 'withdrawn', 'stale')),
	CONSTRAINT "escalation_hops_version_check" CHECK ("escalation_hops"."version" >= 1)
);
--> statement-breakpoint
CREATE TABLE "escalation_outbox_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"company_id" uuid NOT NULL,
	"issue_id" uuid NOT NULL,
	"hop_id" uuid,
	"event_type" text NOT NULL,
	"dedupe_key" text NOT NULL,
	"payload" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"claimed_at" timestamp with time zone,
	"next_attempt_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_error" text,
	"delivered_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "escalation_policies" (
	"company_id" uuid PRIMARY KEY NOT NULL,
	"mode" text DEFAULT 'legacy' NOT NULL,
	"executive_agent_id" uuid,
	"lead_agent_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"mine_default" text DEFAULT 'participated' NOT NULL,
	"generation" integer DEFAULT 0 NOT NULL,
	"updated_by_user_id" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "escalation_policies_mode_check" CHECK ("escalation_policies"."mode" in ('legacy', 'observe', 'enforce')),
	CONSTRAINT "escalation_policies_mine_default_check" CHECK ("escalation_policies"."mine_default" in ('participated', 'action')),
	CONSTRAINT "escalation_policies_generation_check" CHECK ("escalation_policies"."generation" >= 0)
);
--> statement-breakpoint
CREATE TABLE "escalation_presentation_jobs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"company_id" uuid NOT NULL,
	"issue_id" uuid NOT NULL,
	"hop_id" uuid NOT NULL,
	"operation_id" text NOT NULL,
	"native_type" text NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"lease_expires_at" timestamp with time zone,
	"receipt" jsonb,
	"last_error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "escalation_presentation_jobs_status_check" CHECK ("escalation_presentation_jobs"."status" in ('pending', 'dispatched', 'acknowledged', 'quarantined')),
	CONSTRAINT "escalation_presentation_jobs_attempts_check" CHECK ("escalation_presentation_jobs"."attempts" >= 0)
);
--> statement-breakpoint
ALTER TABLE "escalation_audit_log" ADD CONSTRAINT "escalation_audit_log_company_id_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."companies"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_audit_log" ADD CONSTRAINT "escalation_audit_log_issue_id_issues_id_fk" FOREIGN KEY ("issue_id") REFERENCES "public"."issues"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_audit_log" ADD CONSTRAINT "escalation_audit_log_hop_id_escalation_hops_id_fk" FOREIGN KEY ("hop_id") REFERENCES "public"."escalation_hops"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_company_id_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."companies"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_issue_id_issues_id_fk" FOREIGN KEY ("issue_id") REFERENCES "public"."issues"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_original_creator_agent_id_agents_id_fk" FOREIGN KEY ("original_creator_agent_id") REFERENCES "public"."agents"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_origin_sender_agent_id_agents_id_fk" FOREIGN KEY ("origin_sender_agent_id") REFERENCES "public"."agents"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_sender_agent_id_agents_id_fk" FOREIGN KEY ("sender_agent_id") REFERENCES "public"."agents"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_addressee_agent_id_agents_id_fk" FOREIGN KEY ("addressee_agent_id") REFERENCES "public"."agents"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_hops" ADD CONSTRAINT "escalation_hops_resolved_by_agent_id_agents_id_fk" FOREIGN KEY ("resolved_by_agent_id") REFERENCES "public"."agents"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_outbox_events" ADD CONSTRAINT "escalation_outbox_events_company_id_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."companies"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_outbox_events" ADD CONSTRAINT "escalation_outbox_events_issue_id_issues_id_fk" FOREIGN KEY ("issue_id") REFERENCES "public"."issues"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_outbox_events" ADD CONSTRAINT "escalation_outbox_events_hop_id_escalation_hops_id_fk" FOREIGN KEY ("hop_id") REFERENCES "public"."escalation_hops"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_policies" ADD CONSTRAINT "escalation_policies_company_id_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."companies"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_policies" ADD CONSTRAINT "escalation_policies_executive_agent_id_agents_id_fk" FOREIGN KEY ("executive_agent_id") REFERENCES "public"."agents"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_presentation_jobs" ADD CONSTRAINT "escalation_presentation_jobs_company_id_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."companies"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_presentation_jobs" ADD CONSTRAINT "escalation_presentation_jobs_issue_id_issues_id_fk" FOREIGN KEY ("issue_id") REFERENCES "public"."issues"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "escalation_presentation_jobs" ADD CONSTRAINT "escalation_presentation_jobs_hop_id_escalation_hops_id_fk" FOREIGN KEY ("hop_id") REFERENCES "public"."escalation_hops"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "escalation_audit_log_company_created_idx" ON "escalation_audit_log" USING btree ("company_id","created_at");--> statement-breakpoint
CREATE INDEX "escalation_audit_log_hop_idx" ON "escalation_audit_log" USING btree ("hop_id");--> statement-breakpoint
CREATE INDEX "escalation_hops_company_issue_idx" ON "escalation_hops" USING btree ("company_id","issue_id","created_at");--> statement-breakpoint
CREATE INDEX "escalation_hops_company_addressee_state_idx" ON "escalation_hops" USING btree ("company_id","addressee_agent_id","status","issue_id");--> statement-breakpoint
CREATE UNIQUE INDEX "escalation_hops_predecessor_uq" ON "escalation_hops" USING btree ("predecessor_id") WHERE "escalation_hops"."predecessor_id" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "escalation_hops_request_key_uq" ON "escalation_hops" USING btree ("company_id","issue_id","origin_sender_agent_id","idempotency_key") WHERE "escalation_hops"."idempotency_key" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "escalation_outbox_events_dedupe_uq" ON "escalation_outbox_events" USING btree ("dedupe_key");--> statement-breakpoint
CREATE INDEX "escalation_outbox_events_pending_idx" ON "escalation_outbox_events" USING btree ("company_id","status","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "escalation_presentation_jobs_hop_uq" ON "escalation_presentation_jobs" USING btree ("hop_id");--> statement-breakpoint
CREATE UNIQUE INDEX "escalation_presentation_jobs_operation_uq" ON "escalation_presentation_jobs" USING btree ("company_id","operation_id") WHERE "escalation_presentation_jobs"."operation_id" IS NOT NULL;