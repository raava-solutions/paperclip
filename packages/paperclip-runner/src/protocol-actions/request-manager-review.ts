/** Canonical live contract for `request_manager_review`. */
export const requestManagerReviewAction = {
  "id": "request_manager_review",
  "canonical": {
    "operationId": "request_manager_review",
    "surfaces": [
      "live"
    ],
    "placement": "always_agent_tool",
    "optionalGroup": null,
    "requiredClaims": [],
    "taskModes": [
      "standard",
      "planning",
      "ask",
      "skill_test"
    ],
    "sideEffectClass": "task_write",
    "idempotency": "required",
    "disabledByDefault": false,
    "realBindingStatus": "live_codex",
    "realServiceBinding": "PaperclipRunnerToolAuthority",
    "prpEvidence": "Authenticated PRP tool input/result and escalation audit records.",
    "prpBindingStatus": "bound",
    "legacyAliases": []
  },
  "documentation": {
    "title": "Request manager review",
    "description": "Create a durable manager review routed through the company's designated escalation path. Supply the designated next manager as addresseeAgentId and a fresh idempotencyKey for each different request.",
    "note": "Requires escalation enforcement and a designated escalation route."
  },
  "examples": {
    "call": {
      "operationId": "request_manager_review",
      "input": {
        "idempotencyKey": "manager-review-v1",
        "addresseeAgentId": "00000000-0000-4000-8000-000000000000",
        "purpose": "advice",
        "prompt": "Should this plan proceed?"
      }
    },
    "success": {
      "ok": true,
      "operationId": "request_manager_review",
      "result": {}
    }
  },
  "live": {
    "order": 65,
    "descriptor": {
      "schema": "paperclip.semantic-tool.v1",
      "operationId": "request_manager_review",
      "version": 1,
      "title": "Request manager review",
      "description": "Create a durable manager review routed through the company's designated escalation path. Supply the designated next manager as addresseeAgentId and a fresh idempotencyKey for each different request.",
      "exposure": "always",
      "requiredClaims": [],
      "allowedModes": [
        "standard",
        "planning",
        "ask",
        "skill_test"
      ],
      "inputSchema": {
        "type": "object",
        "properties": {
          "idempotencyKey": {
            "type": "string",
            "description": "Caller-stable retry key.",
            "minLength": 1,
            "maxLength": 240
          },
          "addresseeAgentId": {
            "type": "string",
            "description": "Designated next manager agent id.",
            "minLength": 1,
            "maxLength": 240
          },
          "purpose": {
            "enum": [
              "advice",
              "human_referral"
            ]
          },
          "prompt": {
            "type": "string",
            "description": "Manager review prompt.",
            "minLength": 1,
            "maxLength": 1000
          },
          "targetRevisionId": {
            "type": [
              "string",
              "null"
            ],
            "description": "Optional bound document revision.",
            "maxLength": 240
          }
        },
        "required": [
          "idempotencyKey",
          "addresseeAgentId",
          "purpose",
          "prompt"
        ],
        "additionalProperties": false
      },
      "outputSchema": {
        "type": "object",
        "additionalProperties": true
      }
    }
  },
  "scenario": null
} as const;
