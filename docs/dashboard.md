# Dashboard guide

The dashboard lives at `/dashboard` and requires a Discord login. Only servers where you are the owner or have **Manage Server** are listed. Everything shown comes from stored PostgreSQL records for the selected server; the header shows the live connection state and the bot status heartbeat.

Every page is server-aware: selecting a server in the sidebar changes the data on all pages, and real-time frames from the API refresh the active page when something changes.

## Pages

| Route | Page | What you can do |
| --- | --- | --- |
| `/dashboard` | **Overview** | Security posture, member count, recent joins, 24h detections and blocked count, active/critical incidents, raid attempts, verification summary, moderation activity, recent security events, trend charts over 7/14/30 days. |
| `/dashboard/security` | **Security Center** | Overall status and score, active threats, recent incidents, threat-intelligence provider status, protection status of every module, engine-generated recommendations, event timeline. |
| `/dashboard/protection` | **Protection** | Dedicated forms for Anti-Raid, Anti-Nuke, Anti-Spam, AutoMod (rule editor with matcher/action pickers and a live tester), Anti-Phishing, Anti-Impersonation (protected identities), Anti-Bot (allowlist) and Verification (policy, prompt text and live `VerificationPreview`). Each form validates and saves through `PUT /policies/:key`. |
| `/dashboard/moderation` | **Moderation Center** | Tabs: **Cases** (filter, search, open a case, create a new case, add notes, change status), **Active punishments**, **Appeals** (accept/deny with resolution), **Member lookup** (snapshot, risk, case history), **Moderator analytics**. |
| `/dashboard/incidents` | **Incident Center** | Incident list with filters, detail view with timeline (detections, events, actions), affected users, evidence payloads, assignment, status and resolution notes, Markdown/JSON export. |
| `/dashboard/automation` | **Automation** | List workflows with enable switches, delete confirmation, templates (create a paused workflow from the engine's template library), recent executions. |
| `/dashboard/automation/[id]` | **Workflow builder** | Visual editor: trigger selection, recursive condition tree (all/any/not with field, operator, value), action blocks (nested under then/otherwise branches), delays, priority, cooldown, dry-run test panel with a mock context, execution history. `new` creates a workflow. |
| `/dashboard/logs` | **Logs & Audit** | Event search with category, severity, user, incident, date-range filters; expandable payload rows; CSV/JSONL export; tab for the audit trail. |
| `/dashboard/verification` | **Verification Manager** | 30-day statistics, current policy summary with prompt preview, verification records filtered by status. |
| `/dashboard/analytics` | **Analytics** | Charts for incidents and detections over time, categories, severity mix, join activity, raid/spam trends, moderation activity, verification conversion, false-positive rate and automated-response effectiveness. |
| `/dashboard/settings` | **Settings** | General (timezone, locale, accent colour, retention, log/alert channels), notifications, trusted administrators, protected resources, exemptions, threat-intel indicators (add/delete guild-scoped), plan & limits, export data, delete all data (requires typing `DELETE`). |

## Public website

The marketing site under `/` includes: Home, Features, Security, Docs, Commands, Changelog, Status (live API/bot status), FAQ, Support, Privacy Policy, Terms of Service and Login. Content is static and factual; there are no invented customer counts, testimonials or certifications.

## Accessibility and theming

- Dark and light themes plus five accent colours (signal, cyan, amber, violet, rose) are stored in `localStorage` and applied through CSS variables; the accent can also be set per server from Settings or `/config accent`.
- All interactive elements are keyboard reachable buttons, links or native form controls with visible focus rings and `aria` labels.
- Charts use colour plus labels, and key figures are also printed as text.
- Layouts are responsive from small mobile widths to wide desktops; tables collapse into stacked rows on narrow screens.

## Live updates

The dashboard opens a WebSocket connection to `/api/v1/ws` with a one-time ticket. When the API publishes frames such as `incident.updated`, `policy.updated`, `case.updated`, `verification.updated`, `lockdown.updated` or `bot.status`, the current page reloads its data. If `NEXT_PUBLIC_WS_URL` is set, the browser connects to that URL instead of the same-origin `/api/v1/ws` path (useful when the API is on a separate domain that supports WebSocket upgrades).
