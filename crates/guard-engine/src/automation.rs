//! Event-driven automation engine. Workflows are ordered lists of action steps
//! and conditional branches with optional delays. Evaluation produces a plan of
//! steps; the bot executes the plan and records the execution history.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use guard_core::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerType {
    MemberJoin,
    SuspiciousAccountJoin,
    RaidDetected,
    SpamDetected,
    MaliciousLinkDetected,
    PermissionChange,
    UnauthorizedBotAdded,
    VerificationFailed,
    ModerationAction,
}

impl TriggerType {
    pub const ALL: [TriggerType; 9] = [
        TriggerType::MemberJoin,
        TriggerType::SuspiciousAccountJoin,
        TriggerType::RaidDetected,
        TriggerType::SpamDetected,
        TriggerType::MaliciousLinkDetected,
        TriggerType::PermissionChange,
        TriggerType::UnauthorizedBotAdded,
        TriggerType::VerificationFailed,
        TriggerType::ModerationAction,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            TriggerType::MemberJoin => "member_join",
            TriggerType::SuspiciousAccountJoin => "suspicious_account_join",
            TriggerType::RaidDetected => "raid_detected",
            TriggerType::SpamDetected => "spam_detected",
            TriggerType::MaliciousLinkDetected => "malicious_link_detected",
            TriggerType::PermissionChange => "permission_change",
            TriggerType::UnauthorizedBotAdded => "unauthorized_bot_added",
            TriggerType::VerificationFailed => "verification_failed",
            TriggerType::ModerationAction => "moderation_action",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }
    pub fn label(self) -> &'static str {
        match self {
            TriggerType::MemberJoin => "Member joins",
            TriggerType::SuspiciousAccountJoin => "Suspicious account joins",
            TriggerType::RaidDetected => "Raid detected",
            TriggerType::SpamDetected => "Spam detected",
            TriggerType::MaliciousLinkDetected => "Malicious link detected",
            TriggerType::PermissionChange => "Permission change",
            TriggerType::UnauthorizedBotAdded => "Unauthorized bot added",
            TriggerType::VerificationFailed => "Verification failed",
            TriggerType::ModerationAction => "Moderation action performed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    Contains,
    NotContains,
    In,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Condition {
    All {
        #[serde(default)]
        conditions: Vec<Condition>,
    },
    Any {
        #[serde(default)]
        conditions: Vec<Condition>,
    },
    Not {
        condition: Box<Condition>,
    },
    AccountAgeDays {
        op: CompareOp,
        value: i64,
    },
    RiskScore {
        op: CompareOp,
        value: f64,
    },
    HasRole {
        #[serde(with = "guard_core::idstring")]
        role_id: i64,
    },
    InChannel {
        #[serde(with = "guard_core::idstring")]
        channel_id: i64,
    },
    SeverityAtLeast {
        severity: Severity,
    },
    PreviousOffenses {
        op: CompareOp,
        value: i64,
    },
    Field {
        path: String,
        op: CompareOp,
        value: Value,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkflowAction {
    DeleteMessages {
        #[serde(default)]
        count: Option<u32>,
    },
    Warn {
        #[serde(default)]
        reason: String,
    },
    Timeout {
        minutes: u32,
    },
    Quarantine {
        #[serde(default)]
        reason: String,
    },
    NotifyAdmins {
        message: String,
    },
    CreateIncident {
        title: String,
    },
    ActivateLockdown {
        minutes: u32,
    },
    RequireVerification,
    AddRole {
        #[serde(with = "guard_core::idstring")]
        role_id: i64,
    },
    Log {
        message: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkflowNode {
    Action {
        action: WorkflowAction,
        #[serde(default)]
        delay_seconds: u64,
    },
    Branch {
        condition: Condition,
        #[serde(default)]
        then: Vec<WorkflowNode>,
        #[serde(default)]
        otherwise: Vec<WorkflowNode>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Workflow {
    #[serde(default)]
    pub nodes: Vec<WorkflowNode>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AutomationContext {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    #[serde(default)]
    pub trigger: Option<TriggerType>,
    #[serde(default)]
    pub event: Value,
    #[serde(default)]
    pub account_age_days: Option<i64>,
    #[serde(default)]
    pub risk_score: u8,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub previous_offenses: i64,
    #[serde(default, with = "guard_core::idstring::vec")]
    pub user_roles: Vec<i64>,
    #[serde(default, with = "guard_core::idstring::opt")]
    pub channel_id: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlannedStep {
    pub action: WorkflowAction,
    /// Delay before this step runs, including delays inherited from parent branches.
    pub delay_seconds: u64,
    /// Human-readable path such as "root" or "branch 1 > then".
    pub branch_path: String,
}

// ----------------------------------------------------------------- evaluation --

fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

fn compare_values(left: &Value, op: CompareOp, right: &Value) -> bool {
    match op {
        CompareOp::Eq => values_equal(left, right),
        CompareOp::Ne => !values_equal(left, right),
        CompareOp::Lt | CompareOp::Lte | CompareOp::Gt | CompareOp::Gte => {
            let (Some(l), Some(r)) = (as_f64(left), as_f64(right)) else {
                return false;
            };
            match op {
                CompareOp::Lt => l < r,
                CompareOp::Lte => l <= r,
                CompareOp::Gt => l > r,
                CompareOp::Gte => l >= r,
                _ => false,
            }
        }
        CompareOp::Contains => match left {
            Value::String(s) => right
                .as_str()
                .is_some_and(|r| s.to_lowercase().contains(&r.to_lowercase())),
            Value::Array(a) => a.iter().any(|item| values_equal(item, right)),
            _ => false,
        },
        CompareOp::NotContains => match left {
            Value::String(s) => right
                .as_str()
                .is_some_and(|r| !s.to_lowercase().contains(&r.to_lowercase())),
            Value::Array(a) => !a.iter().any(|item| values_equal(item, right)),
            _ => false,
        },
        CompareOp::In => match right {
            Value::Array(a) => a.iter().any(|item| values_equal(left, item)),
            _ => false,
        },
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (as_f64(a), as_f64(b)) {
        if a.is_number() || b.is_number() {
            return (x - y).abs() < f64::EPSILON;
        }
    }
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.eq_ignore_ascii_case(y),
        _ => a == b,
    }
}

/// Resolves a dot path like `message.has_link` or `detection.kind` in the event JSON.
fn resolve_path<'a>(event: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = event;
    for part in path.split('.') {
        if part.is_empty() {
            continue;
        }
        cur = match cur {
            Value::Object(map) => map.get(part)?,
            Value::Array(arr) => arr.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

pub fn evaluate_condition(condition: &Condition, ctx: &AutomationContext) -> bool {
    match condition {
        Condition::All { conditions } => conditions.iter().all(|c| evaluate_condition(c, ctx)),
        Condition::Any { conditions } => conditions.iter().any(|c| evaluate_condition(c, ctx)),
        Condition::Not { condition } => !evaluate_condition(condition, ctx),
        Condition::AccountAgeDays { op, value } => {
            let left = Value::from(ctx.account_age_days.unwrap_or(i64::MAX));
            let right = Value::from(*value);
            if ctx.account_age_days.is_none() {
                return false;
            }
            match op {
                CompareOp::Eq
                | CompareOp::Ne
                | CompareOp::Lt
                | CompareOp::Lte
                | CompareOp::Gt
                | CompareOp::Gte => compare_values(&left, *op, &right),
                _ => false,
            }
        }
        Condition::RiskScore { op, value } => {
            compare_values(&Value::from(ctx.risk_score), *op, &Value::from(*value))
        }
        Condition::HasRole { role_id } => ctx.user_roles.contains(role_id),
        Condition::InChannel { channel_id } => ctx.channel_id == Some(*channel_id),
        Condition::SeverityAtLeast { severity } => ctx.severity >= *severity,
        Condition::PreviousOffenses { op, value } => compare_values(
            &Value::from(ctx.previous_offenses),
            *op,
            &Value::from(*value),
        ),
        Condition::Field { path, op, value } => match resolve_path(&ctx.event, path) {
            Some(left) => compare_values(left, *op, value),
            None => false,
        },
    }
}

fn walk(
    nodes: &[WorkflowNode],
    ctx: &AutomationContext,
    base_delay: u64,
    path: &str,
    out: &mut Vec<PlannedStep>,
) {
    let mut cumulative = base_delay;
    for (idx, node) in nodes.iter().enumerate() {
        match node {
            WorkflowNode::Action {
                action,
                delay_seconds,
            } => {
                cumulative = cumulative.saturating_add(*delay_seconds);
                out.push(PlannedStep {
                    action: action.clone(),
                    delay_seconds: cumulative,
                    branch_path: path.to_string(),
                });
            }
            WorkflowNode::Branch {
                condition,
                then,
                otherwise,
            } => {
                let taken = if evaluate_condition(condition, ctx) {
                    then
                } else {
                    otherwise
                };
                let label = if evaluate_condition(condition, ctx) {
                    "then"
                } else {
                    "otherwise"
                };
                walk(
                    taken,
                    ctx,
                    cumulative,
                    &format!("{path} > branch {} {label}", idx + 1),
                    out,
                );
            }
        }
    }
}

/// Produces the ordered plan for a workflow. Never executes anything.
pub fn plan_workflow(workflow: &Workflow, ctx: &AutomationContext) -> Vec<PlannedStep> {
    let mut out = Vec::new();
    walk(&workflow.nodes, ctx, 0, "root", &mut out);
    out
}

fn count_nodes(
    nodes: &[WorkflowNode],
    depth: usize,
    errors: &mut Vec<String>,
    where_: &str,
) -> usize {
    if depth > 6 {
        errors.push(format!("{where_}: branching is nested too deeply (max 6)"));
        return nodes.len();
    }
    let mut count = 0;
    for (i, node) in nodes.iter().enumerate() {
        count += 1;
        match node {
            WorkflowNode::Action {
                action,
                delay_seconds,
            } => {
                if *delay_seconds > 86_400 {
                    errors.push(format!("{where_}: step {} delay exceeds 24 hours", i + 1));
                }
                validate_action(action, errors, &format!("{where_} step {}", i + 1));
            }
            WorkflowNode::Branch {
                condition,
                then,
                otherwise,
            } => {
                validate_condition(condition, errors, &format!("{where_} branch {}", i + 1));
                count += count_nodes(
                    then,
                    depth + 1,
                    errors,
                    &format!("{where_} branch {} then", i + 1),
                );
                count += count_nodes(
                    otherwise,
                    depth + 1,
                    errors,
                    &format!("{where_} branch {} otherwise", i + 1),
                );
            }
        }
    }
    count
}

fn validate_action(action: &WorkflowAction, errors: &mut Vec<String>, where_: &str) {
    match action {
        WorkflowAction::Timeout { minutes } => {
            if *minutes == 0 || *minutes > 40_320 {
                errors.push(format!(
                    "{where_}: timeout must be between 1 and 40320 minutes"
                ));
            }
        }
        WorkflowAction::ActivateLockdown { minutes } => {
            if *minutes == 0 || *minutes > 1_440 {
                errors.push(format!(
                    "{where_}: lockdown must be between 1 and 1440 minutes"
                ));
            }
        }
        WorkflowAction::DeleteMessages { count } => {
            if count.is_some_and(|c| c == 0 || c > 100) {
                errors.push(format!("{where_}: delete count must be between 1 and 100"));
            }
        }
        WorkflowAction::AddRole { role_id } => {
            if *role_id <= 0 {
                errors.push(format!("{where_}: add_role needs a valid role id"));
            }
        }
        WorkflowAction::Warn { reason } => {
            if reason.chars().count() > 400 {
                errors.push(format!("{where_}: warn reason is too long"));
            }
        }
        WorkflowAction::Quarantine { reason } => {
            if reason.chars().count() > 400 {
                errors.push(format!("{where_}: quarantine reason is too long"));
            }
        }
        WorkflowAction::NotifyAdmins { message } | WorkflowAction::Log { message } => {
            if message.trim().is_empty() {
                errors.push(format!("{where_}: message must not be empty"));
            }
            if message.chars().count() > 1000 {
                errors.push(format!("{where_}: message is too long (max 1000)"));
            }
        }
        WorkflowAction::CreateIncident { title } => {
            if title.trim().is_empty() {
                errors.push(format!("{where_}: incident title must not be empty"));
            }
            if title.chars().count() > 160 {
                errors.push(format!("{where_}: incident title is too long"));
            }
        }
        WorkflowAction::RequireVerification => {}
    }
}

fn validate_condition(condition: &Condition, errors: &mut Vec<String>, where_: &str) {
    match condition {
        Condition::All { conditions } | Condition::Any { conditions } => {
            if conditions.len() > 25 {
                errors.push(format!("{where_}: too many sub-conditions (max 25)"));
            }
            for c in conditions {
                validate_condition(c, errors, where_);
            }
        }
        Condition::Not { condition } => validate_condition(condition, errors, where_),
        Condition::Field { path, .. } => {
            if path.trim().is_empty() || path.len() > 120 {
                errors.push(format!("{where_}: field path must be 1-120 characters"));
            }
        }
        _ => {}
    }
}

/// Validates structure and limits. `max_steps` comes from the guild plan.
pub fn validate_workflow(workflow: &Workflow, max_steps: usize) -> Result<usize, Vec<String>> {
    let mut errors = Vec::new();
    if workflow.nodes.is_empty() {
        errors.push("workflow must contain at least one step".into());
    }
    let count = count_nodes(&workflow.nodes, 0, &mut errors, "workflow");
    if count > max_steps {
        errors.push(format!(
            "workflow has {count} blocks; the current plan allows {max_steps}"
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let has_action = plan_workflow(
        workflow,
        &AutomationContext {
            trigger: None,
            ..Default::default()
        },
    );
    // A workflow with only branches that resolve to no actions on an empty
    // context is still valid if any branch contains an action; do a structural check.
    fn any_action(nodes: &[WorkflowNode]) -> bool {
        nodes.iter().any(|n| match n {
            WorkflowNode::Action { .. } => true,
            WorkflowNode::Branch {
                then, otherwise, ..
            } => any_action(then) || any_action(otherwise),
        })
    }
    if !any_action(&workflow.nodes) && has_action.is_empty() {
        return Err(vec!["workflow must contain at least one action".into()]);
    }
    Ok(count)
}

// ------------------------------------------------------------------ templates --

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub trigger: TriggerType,
    pub definition: Workflow,
}

/// Starter templates shown in the automation builder.
pub fn templates() -> Vec<WorkflowTemplate> {
    vec![
        WorkflowTemplate {
            id: "quarantine-new-accounts".into(),
            name: "Hold new accounts for verification".into(),
            description: "When a member joins with an account younger than 7 days, quarantine them and require CAPTCHA verification. Otherwise do nothing.".into(),
            trigger: TriggerType::MemberJoin,
            definition: Workflow {
                nodes: vec![WorkflowNode::Branch {
                    condition: Condition::AccountAgeDays { op: CompareOp::Lt, value: 7 },
                    then: vec![
                        WorkflowNode::Action {
                            action: WorkflowAction::Quarantine { reason: "New account requires verification".into() },
                            delay_seconds: 0,
                        },
                        WorkflowNode::Action {
                            action: WorkflowAction::RequireVerification,
                            delay_seconds: 0,
                        },
                    ],
                    otherwise: vec![],
                }],
            },
        },
        WorkflowTemplate {
            id: "raid-response".into(),
            name: "Raid response: lockdown and escalate".into(),
            description: "When a raid is detected, lock down new joins, require verification and notify the administrator channel.".into(),
            trigger: TriggerType::RaidDetected,
            definition: Workflow {
                nodes: vec![
                    WorkflowNode::Action { action: WorkflowAction::ActivateLockdown { minutes: 30 }, delay_seconds: 0 },
                    WorkflowNode::Action { action: WorkflowAction::RequireVerification, delay_seconds: 0 },
                    WorkflowNode::Action {
                        action: WorkflowAction::NotifyAdmins { message: "Raid response workflow activated lockdown for 30 minutes.".into() },
                        delay_seconds: 0,
                    },
                ],
            },
        },
        WorkflowTemplate {
            id: "phishing-strike".into(),
            name: "Phishing message strike".into(),
            description: "When a malicious link is detected, delete the message and time out the sender for one hour.".into(),
            trigger: TriggerType::MaliciousLinkDetected,
            definition: Workflow {
                nodes: vec![
                    WorkflowNode::Action { action: WorkflowAction::DeleteMessages { count: Some(1) }, delay_seconds: 0 },
                    WorkflowNode::Action { action: WorkflowAction::Timeout { minutes: 60 }, delay_seconds: 0 },
                    WorkflowNode::Action {
                        action: WorkflowAction::Log { message: "Phishing strike executed: message removed, sender timed out.".into() },
                        delay_seconds: 0,
                    },
                ],
            },
        },
        WorkflowTemplate {
            id: "unauthorized-bot-alert".into(),
            name: "Escalate unauthorized bots".into(),
            description: "When an unauthorized bot is added, open an incident and notify administrators.".into(),
            trigger: TriggerType::UnauthorizedBotAdded,
            definition: Workflow {
                nodes: vec![
                    WorkflowNode::Action { action: WorkflowAction::CreateIncident { title: "Unauthorized bot added".into() }, delay_seconds: 0 },
                    WorkflowNode::Action {
                        action: WorkflowAction::NotifyAdmins { message: "A bot that is not on the allowlist was added. Review its permissions.".into() },
                        delay_seconds: 0,
                    },
                ],
            },
        },
        WorkflowTemplate {
            id: "repeat-spam-escalation".into(),
            name: "Escalate repeat spam offenders".into(),
            description: "When spam is detected and the member already has 2 or more offenses, quarantine them after deleting the messages.".into(),
            trigger: TriggerType::SpamDetected,
            definition: Workflow {
                nodes: vec![
                    WorkflowNode::Action { action: WorkflowAction::DeleteMessages { count: Some(5) }, delay_seconds: 0 },
                    WorkflowNode::Branch {
                        condition: Condition::PreviousOffenses { op: CompareOp::Gte, value: 2 },
                        then: vec![WorkflowNode::Action {
                            action: WorkflowAction::Quarantine { reason: "Repeat spam offender".into() },
                            delay_seconds: 0,
                        }],
                        otherwise: vec![WorkflowNode::Action {
                            action: WorkflowAction::Warn { reason: "Spam is not allowed".into() },
                            delay_seconds: 5,
                        }],
                    },
                ],
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> AutomationContext {
        AutomationContext {
            guild_id: 1,
            trigger: Some(TriggerType::MemberJoin),
            event: serde_json::json!({ "user": { "is_bot": false, "name": "newbie" }, "message": { "has_link": true } }),
            account_age_days: Some(3),
            risk_score: 70,
            severity: Severity::High,
            previous_offenses: 1,
            user_roles: vec![10, 20],
            channel_id: Some(55),
        }
    }

    #[test]
    fn branch_selects_then_and_otherwise() {
        let wf = Workflow {
            nodes: vec![WorkflowNode::Branch {
                condition: Condition::AccountAgeDays {
                    op: CompareOp::Lt,
                    value: 7,
                },
                then: vec![WorkflowNode::Action {
                    action: WorkflowAction::Quarantine {
                        reason: "new".into(),
                    },
                    delay_seconds: 0,
                }],
                otherwise: vec![WorkflowNode::Action {
                    action: WorkflowAction::Log {
                        message: "old".into(),
                    },
                    delay_seconds: 0,
                }],
            }],
        };
        let plan = plan_workflow(&wf, &ctx());
        assert_eq!(plan.len(), 1);
        assert!(matches!(plan[0].action, WorkflowAction::Quarantine { .. }));
        let mut c = ctx();
        c.account_age_days = Some(100);
        let plan = plan_workflow(&wf, &c);
        assert!(matches!(plan[0].action, WorkflowAction::Log { .. }));
    }

    #[test]
    fn combinators_and_field_conditions() {
        let c = Condition::All {
            conditions: vec![
                Condition::Any {
                    conditions: vec![
                        Condition::RiskScore {
                            op: CompareOp::Gte,
                            value: 60.0,
                        },
                        Condition::HasRole { role_id: 999 },
                    ],
                },
                Condition::Field {
                    path: "message.has_link".into(),
                    op: CompareOp::Eq,
                    value: Value::Bool(true),
                },
                Condition::Not {
                    condition: Box::new(Condition::InChannel { channel_id: 77 }),
                },
                Condition::SeverityAtLeast {
                    severity: Severity::High,
                },
                Condition::PreviousOffenses {
                    op: CompareOp::Gte,
                    value: 1,
                },
                Condition::Field {
                    path: "user.name".into(),
                    op: CompareOp::Contains,
                    value: Value::from("new"),
                },
                Condition::Field {
                    path: "user.name".into(),
                    op: CompareOp::In,
                    value: serde_json::json!(["newbie", "other"]),
                },
                Condition::Field {
                    path: "missing.path".into(),
                    op: CompareOp::Eq,
                    value: Value::Null,
                },
            ],
        };
        assert!(
            !evaluate_condition(&c, &ctx()),
            "missing field must evaluate false"
        );
        let mut c2 = c.clone();
        if let Condition::All { conditions } = &mut c2 {
            conditions.pop();
        }
        assert!(evaluate_condition(&c2, &ctx()));
    }

    #[test]
    fn delays_accumulate_and_validation_catches_errors() {
        let wf = Workflow {
            nodes: vec![
                WorkflowNode::Action {
                    action: WorkflowAction::Warn {
                        reason: "first".into(),
                    },
                    delay_seconds: 5,
                },
                WorkflowNode::Action {
                    action: WorkflowAction::Timeout { minutes: 10 },
                    delay_seconds: 10,
                },
            ],
        };
        let plan = plan_workflow(&wf, &ctx());
        assert_eq!(plan[0].delay_seconds, 5);
        assert_eq!(plan[1].delay_seconds, 15);
        assert!(validate_workflow(&wf, 10).is_ok());
        assert!(validate_workflow(&wf, 1).is_err());

        let bad = Workflow {
            nodes: vec![WorkflowNode::Action {
                action: WorkflowAction::Timeout { minutes: 0 },
                delay_seconds: 999_999,
            }],
        };
        assert!(validate_workflow(&bad, 10).is_err());
        assert!(validate_workflow(&Workflow::default(), 10).is_err());
    }

    #[test]
    fn all_templates_validate() {
        for t in templates() {
            let result = validate_workflow(&t.definition, 6);
            assert!(result.is_ok(), "template {} invalid: {:?}", t.id, result);
        }
    }

    #[test]
    fn template_plan_with_branch_ordering() {
        let wf = templates()
            .into_iter()
            .find(|t| t.id == "repeat-spam-escalation")
            .unwrap();
        let mut c = ctx();
        c.previous_offenses = 3;
        let plan = plan_workflow(&wf.definition, &c);
        assert_eq!(plan.len(), 2);
        assert!(matches!(plan[1].action, WorkflowAction::Quarantine { .. }));
    }
}
