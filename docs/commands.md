# Slash commands

Guard registers 21 global slash-command groups. Every response is ephemeral. Commands that change configuration require **Manage Server** (or the server owner); moderation commands require Kick, Ban, Manage Messages, Manage Roles or Manage Threads. The bot never acts on the server owner (for containment/moderation) or on itself.

Argument names follow Discord's option names; `<required>` and `[optional]` are marked.

## `/security`
- `status` — posture score, plan, members, 24h detections/blocked, active/critical incidents, raid attempts, pending verifications.
- `health` — every protection module with enabled state and key thresholds.

## `/antiraid`
- `status` — thresholds, severity multiplier, account-age rule, ratio, bot-join and churn thresholds, lockdown/quarantine/verification-escalation/auto-recovery settings.
- `enable enabled:<true|false>`
- `thresholds join_threshold:<1-1000> window_seconds:<5-3600> min_account_age_days:<0-365>`
- `reset` — restore defaults.

## `/antinuke`
- `status` — window, mode, containment options, all ten thresholds, trusted admin count.
- `enable enabled:<true|false>`
- `threshold action:<channel_delete|channel_create|role_delete|role_create|ban|kick|webhook_change|permission_change|bot_add|integration_change> value:<1-1000>`
- `reset`

## `/antispam`
- `status` — all limits, response and escalation settings.
- `enable enabled:<true|false>`
- `limits max_messages:<1-100> window_seconds:<1-600> timeout_minutes:<1-1440>`
- `reset`

## `/automod`
- `list` — rules with id, scope, matchers and actions.
- `test text:<text>` — evaluate text through every rule and show matches and reasons.
- `toggle rule_id:<id>`
- `add-word word:<word> action:<delete|warn|timeout|quarantine>`
- `add-phrase phrase:<phrase> action:<delete|warn|timeout|quarantine>`
- `delete rule_id:<id>`

## `/verification`
- `status` — method, roles, timeout, account age, CAPTCHA settings, delivery.
- `setup verified_role:<role> method:<button|captcha|progressive> [quarantine_role:<role>] [timeout_seconds:<30-86400>]`
- `panel` — post the verification prompt embed with a Verify button in the prompt channel (or the current channel).
- `disable`
- `stats` — 30-day started/verified/pending/failed/expired/escalated, conversion and average completion time.

## `/moderation`
- `ban user:<user> reason:<text> [delete_days:<0-7>]`
- `unban user_id:<id> reason:<text>`
- `kick user:<user> reason:<text>`
- `timeout user:<user> duration:<30m|2h|1d> reason:<text>` (clamped to 60 s … 28 days)
- `untimeout user:<user> reason:<text>`
- `warn user:<user> reason:<text>` — applies configured escalation when enabled.
- `purge count:<1-100> [user:<user>]` — skips messages older than 14 days.
- `softban user:<user> reason:<text>` — ban + immediate unban to clear recent messages.
- `lock [channel:<channel>]` / `unlock [channel:<channel>]` — deny/restore `Send Messages` for `@everyone`.
- `slowmode seconds:<0-21600> [channel:<channel>]`
- `nickname user:<user> [nickname:<text>]` — empty nickname clears it.
- `role-add user:<user> role:<role>` / `role-remove user:<user> role:<role>`
- `quarantine user:<user> reason:<text> [minutes:<n>]` — applies the quarantine role and records the case.
- `unquarantine user:<user>`
- `mass-ban users:<comma/space ids> reason:<text> confirm:<true>` — at most 25 ids, skips owner/Guard/trusted admins; refuses without `confirm:true`.

Each action creates a numbered case with evidence.

## `/cases`
- `view case:<number|id>` — details, evidence, notes.
- `search query:<text>`
- `note case:<number|id> text:<text>`
- `status case:<number|id> status:<open|resolved|appealed|closed>`
- `list [user:<user>]`

## `/warnings`
- `list user:<user>` — open warning cases.
- `clear user:<user> reason:<text>` — resolve all open warnings with a note.

## `/quarantine`
- `add user:<user> reason:<text> [minutes:<n>]`
- `remove user:<user>`
- `list` — active quarantines.

## `/lockdown`
- `start [minutes:<1-1440>] [reason:<text>]` — locks all channels for `@everyone`, alerts admins, starts a timed lockdown (default 30 minutes, lifts automatically).
- `status`

## `/unlockdown`
- `end [reason:<text>]` — lifts the lockdown and restores previous permission overwrites.

## `/logs`
- `channel channel:<channel>` — security log embeds.
- `alerts channel:<channel>` — urgent alerts.
- `recent [limit:<1-25>]`
- `search query:<text> [category:<key>] [severity:<info|low|medium|high|critical>]`

## `/threats`
- `check url:<url>` — lexical analysis + configured providers; never visits the URL; explains that a clean result is not a guarantee.
- `summary` — indicator counts, provider configuration and cooldowns.
- `intel-add indicator:<text> kind:<domain|url|sha256|keyword> [description:<text>]` — server-scoped.
- `intel-remove indicator:<text>` — server-scoped entries only.

## `/trusted`
- `list`
- `add user:<user> [note:<text>]`
- `remove user:<user>`

## `/protect`
- `list`
- `add kind:<role|channel|category|webhook> target_id:<id> [label:<text>]`
- `remove kind:<kind> target_id:<id>`

## `/appeals`
- `submit case_number:<n> reason:<text>` — members appeal their own cases.
- `list [status:<pending|accepted|denied>]`
- `resolve appeal_id:<uuid> decision:<accepted|denied> [resolution:<text>]`

## `/config`
- `view`
- `timezone timezone:<IANA name>`
- `retention days:<1..plan limit>`
- `accent color:<signal|cyan|amber|violet|rose>`
- `locale locale:<code>`
- `exempt kind:<role|channel> target_id:<id> systems:<antispam,automod,impersonation,phishing,antibot,antinuke>`
- `unexempt kind:<kind> target_id:<id>`

## `/analytics`
- `overview [days:<default 7>]`
- `moderation [days:<default 30>]`
- `verification [days:<default 30>]`

Plan windows apply: 14 days on Free, up to 90 days on Pro/Enterprise.

## `/help`
- `[topic:<group>]` — command overview or a group summary with the docs URL.

## `/premium`
- `status` — current plan, limits, and how plans are assigned. States clearly that no payment is processed.
