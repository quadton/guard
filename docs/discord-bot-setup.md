# Discord bot setup

## 1. Create the application

1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create an application named **Guard**.
2. **General Information** → copy the **Application ID** (`DISCORD_CLIENT_ID`) and set a clear description and icon.
3. **OAuth2** → copy the **Client Secret** (`DISCORD_CLIENT_SECRET`) and add the redirect URL described in [oauth2.md](oauth2.md).
4. **Bot** → add a bot user, reset and copy the token (`DISCORD_BOT_TOKEN`).

## 2. Enable privileged intents

In **Bot → Privileged Gateway Intents**, enable:

- **Server Members Intent** — required for join/leave/nickname events, raid detection and verification.
- **Message Content Intent** — required for AutoMod, anti-spam, phishing and impersonation scanning.

The bot requests: `GUILDS`, `GUILD_MEMBERS`, `GUILD_MODERATION`, `GUILD_MESSAGES`, `MESSAGE_CONTENT`, `GUILD_INTEGRATIONS`, `GUILD_WEBHOOKS`. It does **not** request the presence intent.

## 3. Invite Guard

Use **OAuth2 → URL Generator**:

- Scopes: `bot`, `applications.commands`
- Recommended permissions (adjust to your security policy):

| Permission | Why |
| --- | --- |
| View Channels | Read channels and messages |
| Send Messages, Embed Links, Attach Files | Log embeds, verification prompts, CAPTCHA images |
| Read Message History | Delete messages / purge / evidence |
| Manage Messages | Anti-spam, AutoMod deletion, purge |
| Manage Roles | Quarantine role, verified role, stripping roles during containment |
| Manage Channels | Lockdown, channel lock, slowmode |
| Kick Members, Ban Members | Moderation commands and containment |
| Moderate Members | Timeouts |
| Manage Webhooks | Detect and contain webhook abuse |
| Manage Server | Audit-log related actions where Discord requires it |

Guard never requests Administrator, but it needs its role to be **above** the roles it must manage. Discord does not allow a bot to act on members or roles above its highest role.

Invite URL template:

```
https://discord.com/api/oauth2/authorize?client_id=YOUR_CLIENT_ID&permissions=1099780064326&scope=bot%20applications.commands
```

## 4. Command registration

On every `READY`, Guard registers its 21 global slash-command groups. Discord can take up to one hour to publish global command updates. If the log shows a registration failure, check that the token and application ID belong to the same application.

## 5. First steps in a server

1. `/logs channel #guard-logs` and `/logs alerts #guard-alerts` — security events and urgent alerts.
2. `/security health` — see every module's enabled state and thresholds.
3. `/trusted add` — add administrators that anti-nuke must never act against (the owner is always trusted).
4. `/protect add kind:role|channel|category|webhook target_id:…` — mark critical resources.
5. `/verification setup verified_role:@Member method:progressive` then `/verification panel`.
6. `/antiraid status`, `/antinuke status`, `/antispam status` — review defaults and tune with `thresholds`, `threshold` and `limits`.
7. Open the dashboard to configure policies visually and build automations.

## 6. Discord API limits Guard respects

- **Message deletion**: messages older than 14 days cannot be bulk-deleted; `/moderation purge` skips them and reports the count.
- **Bulk delete**: 2–100 messages per request, same channel, under 14 days.
- **Timeouts**: maximum 28 days; Guard clamps longer durations.
- **Audit logs**: Discord throttles audit-log reads; Guard relies on the `GUILD_AUDIT_LOG_ENTRY_CREATE` gateway event and correlates entries in memory instead of polling the audit-log API. Some administrative actions (for example certain integration changes) only appear in the audit log when Discord emits the event.
- **Role hierarchy**: Guard never attempts an action above its own highest role and reports the failure in the detection execution status.
- **Rate limits**: Serenity's HTTP client handles 429 responses with automatic retries; bulk moderation is bounded (mass ban ≤ 25 per run).
