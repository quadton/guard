import type { Severity } from "./types";

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export function fmtDate(iso: string | null | undefined, withTime = true, timeZone = "UTC"): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const opts: Intl.DateTimeFormatOptions = withTime
    ? { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false, timeZone, timeZoneName: "short" }
    : { year: "numeric", month: "short", day: "2-digit", timeZone };
  return new Intl.DateTimeFormat("en-GB", opts).format(d);
}

export function fmtRelative(iso: string | null | undefined): string {
  if (!iso) return "—";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "—";
  const diff = Math.round((Date.now() - then) / 1000);
  const abs = Math.abs(diff);
  const unit = (v: number, s: string) => `${v} ${s}${v === 1 ? "" : "s"}`;
  let text: string;
  if (abs < 45) text = "just now";
  else if (abs < 3600) text = unit(Math.round(abs / 60), "min");
  else if (abs < 86400) text = unit(Math.round(abs / 3600), "hour");
  else if (abs < 2592000) text = unit(Math.round(abs / 86400), "day");
  else text = unit(Math.round(abs / 2592000), "month");
  return text === "just now" ? text : diff >= 0 ? `${text} ago` : `in ${text}`;
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds == null) return "—";
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`;
  return `${Math.round(s / 86400)}d`;
}

export function fmtNumber(n: number | null | undefined): string {
  if (n == null) return "—";
  return new Intl.NumberFormat("en-US").format(n);
}

export function pct(ratio: number | null | undefined): string {
  if (ratio == null || Number.isNaN(ratio)) return "—";
  const v = ratio <= 1 ? ratio * 100 : ratio;
  return `${Math.round(v * 10) / 10}%`;
}

export function titleCase(s: string): string {
  return s.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function fmtId(id: string | number | null | undefined): string {
  if (id == null || id === "") return "—";
  return String(id);
}

export function shortId(id: string | null | undefined, n = 8): string {
  if (!id) return "—";
  return id.length > n ? id.slice(0, n) : id;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

export const SEVERITY_TONE: Record<Severity, "muted" | "info" | "warn" | "danger" | "accent"> = {
  info: "muted",
  low: "info",
  medium: "warn",
  high: "danger",
  critical: "danger",
};

export const CATEGORY_LABELS: Record<string, string> = {
  anti_raid: "Anti-Raid",
  anti_nuke: "Anti-Nuke",
  anti_spam: "Anti-Spam",
  automod: "AutoMod",
  verification: "Verification",
  phishing: "Phishing & Scam",
  impersonation: "Impersonation",
  antibot: "Anti-Bot",
  anti_bot: "Anti-Bot",
  account_security: "Account Security",
  moderation: "Moderation",
  role_change: "Role Changes",
  channel_change: "Channel Changes",
  permission_change: "Permission Changes",
  bot_activity: "Bot Activity",
  admin_action: "Administrative Actions",
  config_change: "Configuration Changes",
  automation: "Automation",
  system: "System",
  appeal: "Appeals",
  trust: "Trust",
  raid: "Anti-Raid",
  nuke: "Anti-Nuke",
  spam: "Anti-Spam",
};

export const EVENT_CATEGORIES = [
  "anti_raid",
  "anti_nuke",
  "anti_spam",
  "automod",
  "verification",
  "phishing",
  "impersonation",
  "antibot",
  "account_security",
  "moderation",
  "role_change",
  "channel_change",
  "permission_change",
  "bot_activity",
  "admin_action",
  "config_change",
  "automation",
  "system",
  "appeal",
  "trust",
];

export const INCIDENT_STATUSES = ["open", "investigating", "contained", "resolved", "false_positive", "closed"];

export const MOD_ACTIONS = [
  "ban",
  "unban",
  "kick",
  "timeout",
  "untimeout",
  "warn",
  "note",
  "purge",
  "softban",
  "lock",
  "unlock",
  "slowmode",
  "nickname",
  "role_add",
  "role_remove",
  "quarantine",
  "unquarantine",
];

export const EXEMPTION_SYSTEMS = ["antispam", "automod", "impersonation", "phishing", "antibot", "antinuke"];

export function statusTone(status: string): "ok" | "warn" | "danger" | "muted" | "info" | "accent" {
  switch (status) {
    case "operational":
    case "healthy":
    case "ok":
    case "verified":
    case "resolved":
    case "accepted":
      return "ok";
    case "elevated":
    case "degraded":
    case "investigating":
    case "pending":
    case "contained":
      return "warn";
    case "critical":
    case "outage":
    case "failed":
    case "open":
    case "denied":
      return "danger";
    default:
      return "muted";
  }
}

export function severityRank(s: string): number {
  return { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[s] ?? 0;
}

export function guildIcon(guildId: string, icon: string | null | undefined, size = 64): string | null {
  if (!icon) return null;
  return `https://cdn.discordapp.com/icons/${guildId}/${icon}.png?size=${size}`;
}

export function avatarUrl(userId: string, avatar: string | null | undefined, size = 64): string | null {
  if (!avatar) return null;
  return `https://cdn.discordapp.com/avatars/${userId}/${avatar}.png?size=${size}`;
}

export function initials(name: string): string {
  const parts = name.replace(/[^\p{L}\p{N} _-]/gu, "").split(/[\s_-]+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

export function listToLines(list: string[]): string {
  return list.join("\n");
}

export function linesToList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function formatActionLabel(action: string): string {
  return titleCase(action.replace(/_/g, " "));
}
