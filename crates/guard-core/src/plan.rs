//! Subscription plans. Guard never fakes payments: the plan is stored per guild
//! and may only be changed by an operator through the database or admin tooling.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    #[default]
    Free,
    Pro,
    Enterprise,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct PlanLimits {
    pub max_automations: i64,
    pub max_workflow_steps: usize,
    pub max_retention_days: i64,
    pub threat_intel_providers: bool,
    pub ai_assistant: bool,
    pub extended_analytics: bool,
    pub max_incident_export_days: i64,
}

impl Plan {
    pub fn parse(s: &str) -> Self {
        match s {
            "pro" => Plan::Pro,
            "enterprise" => Plan::Enterprise,
            _ => Plan::Free,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Plan::Free => "free",
            Plan::Pro => "pro",
            Plan::Enterprise => "enterprise",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Plan::Free => "Free",
            Plan::Pro => "Pro",
            Plan::Enterprise => "Enterprise",
        }
    }
    pub fn limits(self) -> PlanLimits {
        match self {
            Plan::Free => PlanLimits {
                max_automations: 3,
                max_workflow_steps: 6,
                max_retention_days: 30,
                threat_intel_providers: false,
                ai_assistant: false,
                extended_analytics: false,
                max_incident_export_days: 30,
            },
            Plan::Pro => PlanLimits {
                max_automations: 25,
                max_workflow_steps: 20,
                max_retention_days: 180,
                threat_intel_providers: true,
                ai_assistant: true,
                extended_analytics: true,
                max_incident_export_days: 180,
            },
            Plan::Enterprise => PlanLimits {
                max_automations: 100,
                max_workflow_steps: 50,
                max_retention_days: 730,
                threat_intel_providers: true,
                ai_assistant: true,
                extended_analytics: true,
                max_incident_export_days: 730,
            },
        }
    }
    pub fn from_i64(n: i64) -> Self {
        match n {
            1 => Plan::Pro,
            2 => Plan::Enterprise,
            _ => Plan::Free,
        }
    }
}
