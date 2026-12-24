import type { Metadata } from "next";
import { PageHero, Prose } from "@/components/marketing";

export const metadata: Metadata = { title: "Privacy Policy" };

export default function PrivacyPage() {
  return (
    <>
      <PageHero eyebrow="Legal" title="Privacy Policy" lead="Last updated: December 24, 2026. This policy describes the data Guard processes and why." />
      <div className="mx-auto max-w-6xl px-5 py-12 sm:px-8">
        <Prose>
          <p>
            Guard is a Discord security platform developed and published by Quadton (“Quadton”, “we”, “us”). This policy explains what data Guard processes when you use the Guard Discord bot, dashboard, API and website (together, the “Service”). It applies to Guard deployments operated by Quadton and describes the behaviour of the Guard software. If you self-host Guard, the operator of that deployment is responsible for its data.
          </p>

          <h2>1. Data we process</h2>
          <p>Guard collects only what it needs to provide security protection and the dashboard:</p>
          <ul>
            <li><strong>Server data from Discord:</strong> server ID, name, icon, owner ID, member count, and a list of the servers you administer.</li>
            <li><strong>Member data:</strong> Discord user IDs, usernames, display names and nicknames, avatar presence, account creation timestamp, server join timestamp, role IDs, and snapshots of members relevant to moderation and risk scoring.</li>
            <li><strong>Message-derived data:</strong> message metadata and a short excerpt of messages that triggered a detector, are stored in evidence, or are required for a moderation case. Attachment names and types may be recorded; attachment contents are not stored.</li>
            <li><strong>Security records:</strong> detections, incidents, cases, notes, appeals, verification records (including a SHA-256 hash of a CAPTCHA answer, never the answer itself), automation workflows and execution results, threat-intel indicators and structured security events.</li>
            <li><strong>Account and session data for the dashboard:</strong> your Discord user ID, username, avatar hash, the servers you can manage and your Discord permissions. Session tokens are stored only as SHA-256 hashes. We record IP address and user agent for sessions and audit logs.</li>
            <li><strong>Operational data:</strong> service heartbeats, aggregate counters and technical logs needed to run and secure the Service.</li>
          </ul>

          <h2>2. Data we do not collect</h2>
          <ul>
            <li>Discord passwords, user tokens, email addresses or payment details.</li>
            <li>Message history of channels Guard is not configured to protect, or private messages.</li>
            <li>Contents of files or links posted in your server. Guard never visits, downloads or executes suspicious URLs or attachments.</li>
            <li>Device fingerprints, cross-site tracking identifiers or advertising data. The Guard website uses no analytics or advertising trackers.</li>
          </ul>

          <h2>3. Why we process it</h2>
          <ul>
            <li>To operate security modules: detecting raids, nukes, spam, scam links, impersonation and unauthorized bots; applying the policies server administrators configure.</li>
            <li>To provide moderation cases, appeals, incident investigation, logging, analytics and the dashboard.</li>
            <li>To authenticate administrators through Discord OAuth2 and enforce access control (tenant isolation).</li>
            <li>To keep the Service secure, prevent abuse and meet legal obligations.</li>
          </ul>

          <h2>4. Legal bases</h2>
          <p>
            Where data protection law requires a legal basis, we rely on: performance of a contract (providing the Service to administrators who configure it), legitimate interests (securing servers against abuse and protecting the Service), consent where required (optional integrations), and legal obligation where applicable.
          </p>

          <h2>5. Sharing and third parties</h2>
          <p>Guard does not sell data and does not share it with data brokers or advertisers. Data is disclosed only to:</p>
          <ul>
            <li><strong>Discord</strong> — as the platform where the bot operates, via the Discord API.</li>
            <li><strong>Hosting and infrastructure providers</strong> used by the operator of your Guard deployment (for example, the operator&apos;s cloud provider for PostgreSQL, Redis and application hosting).</li>
            <li><strong>Optional threat-intelligence providers</strong> — Google Safe Browsing and URLhaus, when enabled by the server&apos;s plan and configuration: only the URL string being checked is sent.</li>
            <li><strong>Optional AI provider</strong> — if an administrator uses the AI assistant, stored Guard records relevant to the request are sent to the OpenAI-compatible endpoint configured by the operator. The assistant is disabled unless configured.</li>
            <li><strong>Authorities</strong> — where required by law or to protect rights, safety and security.</li>
          </ul>

          <h2>6. Retention and deletion</h2>
          <p>
            Each server has a retention window (Free 30 days, Pro 180 days, Enterprise 730 days) within which Guard keeps events, detections, incidents, automation executions, verification records, audit logs and expired sessions. A retention worker deletes records older than that window. Server administrators can export all stored data for their server as JSON, and permanently delete it from Settings using the verified deletion control. Deletion removes the server&apos;s Guard records from the primary database; backups expire according to the operator&apos;s backup schedule.
          </p>

          <h2>7. Security</h2>
          <p>
            Access to the dashboard requires Discord OAuth2 and is limited to users who can manage the server in Discord. Sessions use httpOnly cookies with CSRF protection. All database queries are parameterised. Access to production systems is restricted to the operator. No method of transmission or storage is completely secure, and Guard cannot guarantee absolute security.
          </p>

          <h2>8. Children</h2>
          <p>Guard is not directed to children under 13 (or the minimum age required in your country to use Discord). The Service is intended for server administrators and moderators.</p>

          <h2>9. Your rights</h2>
          <p>
            Depending on your jurisdiction, you may have the right to access, correct, delete, restrict or object to the processing of your personal data, and to data portability. Server administrators can export and delete server data directly. For other requests, contact the operator of your Guard deployment or Quadton through the Support page. You may also lodge a complaint with your local data-protection authority.
          </p>

          <h2>10. International transfers</h2>
          <p>Guard may process data in countries other than your own, including where Discord and infrastructure providers operate. Where required, appropriate safeguards are used for such transfers.</p>

          <h2>11. Changes to this policy</h2>
          <p>We may update this policy as Guard evolves. Material changes will be reflected by the “Last updated” date and, where appropriate, announced in the changelog or in the dashboard.</p>

          <h2>12. Contact</h2>
          <p>Questions about privacy can be raised through the Support page or the Guard repository at github.com/quadton/guard.</p>
        </Prose>
      </div>
    </>
  );
}
