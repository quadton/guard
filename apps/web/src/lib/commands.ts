// Slash command reference for Guard's Discord bot. Kept in one place so the
// website, docs and help output describe the same commands.

export interface Subcommand {
  name: string;
  args?: string;
  desc: string;
}

export interface CommandGroup {
  name: string;
  description: string;
  access: string;
  subcommands: Subcommand[];
}

export const COMMAND_GROUPS: CommandGroup[] = [
  {
    name: "security",
    description: "Security status and policy health for this server.",
    access: "Manage Server",
    subcommands: [
      { name: "status", desc: "Overall security status, active incidents and 24-hour detections." },
      { name: "health", desc: "Snapshot of every protection module, enabled state and key thresholds." },
    ],
  },
  {
    name: "antiraid",
    description: "Configure raid detection and recovery.",
    access: "Manage Server",
    subcommands: [
      { name: "status", desc: "Current anti-raid thresholds, window and recovery settings." },
      { name: "enable", args: "enabled", desc: "Enable or disable anti-raid protection." },
      { name: "thresholds", args: "join_threshold window_seconds min_account_age_days", desc: "Set the join threshold, detection window and minimum account age." },
      { name: "reset", desc: "Restore the default anti-raid policy." },
    ],
  },
  {
    name: "antinuke",
    description: "Configure destructive-action protection.",
    access: "Manage Server",
    subcommands: [
      { name: "status", desc: "Current thresholds, containment and trust settings." },
      { name: "enable", args: "enabled", desc: "Enable or disable anti-nuke protection." },
      { name: "threshold", args: "action value", desc: "Set one threshold: channel_delete, channel_create, role_delete, role_create, ban, kick, webhook_change, permission_change, bot_add or integration_change." },
      { name: "reset", desc: "Restore the default anti-nuke policy." },
    ],
  },
  {
    name: "antispam",
    description: "Configure flood, duplicate and mention spam protection.",
    access: "Manage Server",
    subcommands: [
      { name: "status", desc: "Current spam limits, timeout and repeat-offender settings." },
      { name: "enable", args: "enabled", desc: "Enable or disable anti-spam protection." },
      { name: "limits", args: "max_messages window_seconds timeout_minutes", desc: "Set message limit, window and timeout duration." },
      { name: "reset", desc: "Restore the default anti-spam policy." },
    ],
  },
  {
    name: "automod",
    description: "Manage AutoMod rules and test content against them.",
    access: "Manage Server",
    subcommands: [
      { name: "list", desc: "List configured rules with id, scope, matchers, actions and state." },
      { name: "test", args: "text", desc: "Run text through the AutoMod engine and show which rules would fire." },
      { name: "toggle", args: "rule_id", desc: "Enable or disable a rule." },
      { name: "add-word", args: "word action", desc: "Create a rule blocking a word. Action: delete, warn, timeout, quarantine." },
      { name: "add-phrase", args: "phrase action", desc: "Create a rule blocking a phrase. Action: delete, warn, timeout, quarantine." },
      { name: "delete", args: "rule_id", desc: "Delete a custom rule." },
    ],
  },
  {
    name: "verification",
    description: "Set up and inspect member verification.",
    access: "Manage Server",
    subcommands: [
      { name: "status", desc: "Current verification policy and settings." },
      { name: "setup", args: "verified_role method [quarantine_role] [timeout_seconds]", desc: "Enable verification with a button, captcha or progressive method." },
      { name: "panel", desc: "Post the verification prompt in the configured prompt channel or the current channel." },
      { name: "disable", desc: "Disable verification for new members." },
      { name: "stats", desc: "Verification totals, conversion rate and recent records." },
    ],
  },
  {
    name: "moderation",
    description: "Moderation actions, each recorded as a numbered case.",
    access: "Moderator permissions per action",
    subcommands: [
      { name: "ban", args: "user reason [delete_days]", desc: "Ban a member and optionally delete recent messages." },
      { name: "unban", args: "user_id reason", desc: "Remove a ban by user id." },
      { name: "kick", args: "user reason", desc: "Kick a member." },
      { name: "timeout", args: "user duration reason", desc: "Timeout a member (for example 30m, 2h, 1d)." },
      { name: "untimeout", args: "user reason", desc: "Remove a timeout." },
      { name: "warn", args: "user reason", desc: "Warn a member and apply configured escalation." },
      { name: "purge", args: "count [user]", desc: "Delete up to 100 recent messages, optionally only from one user." },
      { name: "softban", args: "user reason", desc: "Ban and immediately unban to remove recent messages." },
      { name: "lock", args: "[channel]", desc: "Deny Send Messages for @everyone in a channel." },
      { name: "unlock", args: "[channel]", desc: "Restore Send Messages in a locked channel." },
      { name: "slowmode", args: "seconds [channel]", desc: "Set channel slowmode (0–21600 seconds)." },
      { name: "nickname", args: "user [nickname]", desc: "Set or clear a member's nickname." },
      { name: "role-add", args: "user role", desc: "Add a role to a member." },
      { name: "role-remove", args: "user role", desc: "Remove a role from a member." },
      { name: "quarantine", args: "user reason [minutes]", desc: "Quarantine a member with the quarantine role." },
      { name: "unquarantine", args: "user", desc: "Release a member from quarantine." },
      { name: "mass-ban", args: "users reason confirm", desc: "Ban several user ids at once. Requires confirm:true and respects hierarchy." },
    ],
  },
  {
    name: "cases",
    description: "Search and manage moderation cases.",
    access: "Moderator",
    subcommands: [
      { name: "view", args: "case", desc: "Show a case with evidence and notes." },
      { name: "search", args: "query", desc: "Search cases by user, reason or case number." },
      { name: "note", args: "case text", desc: "Add a moderator note to a case." },
      { name: "status", args: "case status", desc: "Update case status (open, resolved, appealed, closed)." },
      { name: "list", args: "[user]", desc: "List recent cases, optionally for one member." },
    ],
  },
  {
    name: "warnings",
    description: "Review and clear warnings for a member.",
    access: "Moderator",
    subcommands: [
      { name: "list", args: "user", desc: "List active warnings for a member." },
      { name: "clear", args: "user reason", desc: "Mark a member's warnings as resolved." },
    ],
  },
  {
    name: "quarantine",
    description: "Quarantine members who should not interact until reviewed.",
    access: "Moderator",
    subcommands: [
      { name: "add", args: "user reason [minutes]", desc: "Apply quarantine to a member." },
      { name: "remove", args: "user", desc: "Remove quarantine from a member." },
      { name: "list", desc: "List members currently in quarantine." },
    ],
  },
  {
    name: "lockdown",
    description: "Start or inspect an emergency lockdown.",
    access: "Manage Server",
    subcommands: [
      { name: "start", args: "[minutes] [reason]", desc: "Lock protected channels for new members and raise verification requirements." },
      { name: "status", desc: "Show whether a lockdown is active and when it ends." },
    ],
  },
  {
    name: "unlockdown",
    description: "End an active lockdown.",
    access: "Manage Server",
    subcommands: [{ name: "end", args: "[reason]", desc: "Lift the lockdown and restore normal posting permissions." }],
  },
  {
    name: "logs",
    description: "Configure logging and query the structured log.",
    access: "Manage Server",
    subcommands: [
      { name: "channel", args: "channel", desc: "Set the channel that receives security log embeds." },
      { name: "alerts", args: "channel", desc: "Set the channel for urgent administrator alerts." },
      { name: "recent", args: "[limit]", desc: "Show the most recent security events." },
      { name: "search", args: "query [category] [severity]", desc: "Search stored events with optional filters." },
    ],
  },
  {
    name: "threats",
    description: "Check links and manage server threat intelligence.",
    access: "Moderator (check); Manage Server (intel)",
    subcommands: [
      { name: "check", args: "url", desc: "Analyse a URL with local heuristics and configured providers. Never visits it." },
      { name: "summary", desc: "Show threat-intelligence totals and provider status." },
      { name: "intel-add", args: "indicator kind [description]", desc: "Add a server-scoped indicator (domain, url, sha256, keyword)." },
      { name: "intel-remove", args: "indicator", desc: "Remove a server-scoped indicator." },
    ],
  },
  {
    name: "trusted",
    description: "Manage administrators that anti-nuke will not act against.",
    access: "Manage Server",
    subcommands: [
      { name: "list", desc: "List trusted administrators." },
      { name: "add", args: "user [note]", desc: "Add a trusted administrator." },
      { name: "remove", args: "user", desc: "Remove a trusted administrator." },
    ],
  },
  {
    name: "protect",
    description: "Manage protected roles, channels, categories and webhooks.",
    access: "Manage Server",
    subcommands: [
      { name: "list", desc: "List protected resources." },
      { name: "add", args: "kind target_id [label]", desc: "Protect a resource. Kind: role, channel, category, webhook." },
      { name: "remove", args: "kind target_id", desc: "Remove a protected resource." },
    ],
  },
  {
    name: "appeals",
    description: "Submit and resolve moderation appeals.",
    access: "Members (submit); Moderator (list, resolve)",
    subcommands: [
      { name: "submit", args: "case_number reason", desc: "Submit an appeal for your own case." },
      { name: "list", args: "[status]", desc: "List appeals (pending, accepted, denied)." },
      { name: "resolve", args: "appeal_id decision [resolution]", desc: "Accept or deny an appeal." },
    ],
  },
  {
    name: "config",
    description: "Server settings, exemptions and presentation.",
    access: "Manage Server",
    subcommands: [
      { name: "view", desc: "Show server settings: channels, timezone, locale, accent and retention." },
      { name: "timezone", args: "timezone", desc: "Set the IANA timezone used in reports." },
      { name: "retention", args: "days", desc: "Set the data-retention window allowed by your plan." },
      { name: "accent", args: "color", desc: "Set the dashboard accent colour (signal, cyan, amber, violet, rose)." },
      { name: "locale", args: "locale", desc: "Set the language code used in Guard messages." },
      { name: "exempt", args: "kind target_id systems", desc: "Exempt a role or channel from systems (comma-separated)." },
      { name: "unexempt", args: "kind target_id", desc: "Remove an exemption." },
    ],
  },
  {
    name: "analytics",
    description: "Security and moderation analytics for this server.",
    access: "Moderator",
    subcommands: [
      { name: "overview", args: "[days]", desc: "Detection counts, top categories and incident totals." },
      { name: "moderation", args: "[days]", desc: "Case counts, actions and top moderators." },
      { name: "verification", args: "[days]", desc: "Verification conversion and failures." },
    ],
  },
  {
    name: "help",
    description: "How Guard works and where to find documentation.",
    access: "Everyone",
    subcommands: [{ name: "/help", args: "[topic]", desc: "Show command overview and links to documentation." }],
  },
  {
    name: "premium",
    description: "Show this server's plan and limits.",
    access: "Everyone",
    subcommands: [{ name: "status", desc: "Show the current plan, limits and how plans are assigned." }],
  },
];
