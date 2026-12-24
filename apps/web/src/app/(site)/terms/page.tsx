import type { Metadata } from "next";
import { PageHero, Prose } from "@/components/marketing";

export const metadata: Metadata = { title: "Terms of Service" };

export default function TermsPage() {
  return (
    <>
      <PageHero eyebrow="Legal" title="Terms of Service" lead="Last updated: December 24, 2026. These terms govern use of Guard, a Quadton product." />
      <div className="mx-auto max-w-6xl px-5 py-12 sm:px-8">
        <Prose>
          <h2>1. Agreement</h2>
          <p>
            These Terms of Service (“Terms”) are an agreement between you and Quadton (“Quadton”, “we”, “us”) for the use of Guard, including the Guard Discord bot, dashboard, API, website and related software (together, the “Service”). By inviting the bot, signing in or using the Service, you agree to these Terms. If you use Guard on behalf of a server or organisation, you confirm that you have authority to bind it.
          </p>

          <h2>2. The Service</h2>
          <p>
            Guard is a Discord security platform that helps administrators detect and respond to abuse, manage moderation, verify members, automate security workflows and review events. Guard also offers a public website and documentation. Features, limits and availability depend on your plan and on configuration. The Service is provided on an “as available” basis and may change over time.
          </p>

          <h2>3. Discord</h2>
          <p>
            Guard operates on Discord and depends on Discord&apos;s APIs, permissions and policies. Your use of Discord is governed by Discord&apos;s own terms and policies. Quadton is not affiliated with, endorsed by, or sponsored by Discord. Discord may change its platform in ways that affect the Service.
          </p>

          <h2>4. Accounts, access and acceptable use</h2>
          <p>You agree to:</p>
          <ul>
            <li>Only access the dashboard for servers you own or are authorised to manage.</li>
            <li>Not attempt to bypass authentication, CSRF, rate limits, tenant isolation or other access controls.</li>
            <li>Not probe, scan or test the Service for vulnerabilities except through a coordinated disclosure (see Support).</li>
            <li>Not use the Service to harass, discriminate, dox, stalk or unlawfully process personal data, or to violate Discord&apos;s rules or applicable law.</li>
            <li>Not resell, sublicense, scrape or overload the Service, or reverse engineer it except where permitted by law.</li>
            <li>Keep your Discord account and credentials secure. You are responsible for actions taken through your session.</li>
          </ul>

          <h2>5. Server administrators</h2>
          <p>
            Server administrators decide which modules are enabled, which thresholds apply and what automated actions Guard may take. Guard acts according to that configuration and Discord permissions, which can include deleting messages, timing out, kicking or banning members, or stripping roles. Quadton is not responsible for moderation decisions made by server administrators or by the configuration they choose. Review high-severity incidents and tune policies carefully.
          </p>

          <h2>6. Automated detection</h2>
          <p>
            Guard&apos;s detections are probabilistic signals, not proof. Risk scores, confidence values and recommendations are provided as decision support and cannot guarantee that every attack is detected or that every legitimate member is left untouched. You remain responsible for how you use the output and for verifying facts before taking action.
          </p>

          <h2>7. AI assistant</h2>
          <p>
            The optional AI assistant produces generated text from stored Guard data. Output may be inaccurate or incomplete. It has no authority to execute actions, and it does not replace human review. Do not submit content you are not permitted to process to a third-party AI provider configured by the deployment operator.
          </p>

          <h2>8. Plans and fees</h2>
          <p>
            Guard offers Free, Pro and Enterprise tiers with different limits. In this release, plans are assigned by Quadton and the Service does not process payments. No payment is taken and no subscription is created through the dashboard. Quadton may introduce paid plans in the future; terms and pricing will be communicated before any charge applies.
          </p>

          <h2>9. Data</h2>
          <p>
            Our handling of data is described in the <a href="/privacy">Privacy Policy</a>. Server administrators can export and delete their server&apos;s Guard data from Settings. You grant Quadton a limited licence to process data as needed to operate the Service and as described in the Privacy Policy.
          </p>

          <h2>10. Intellectual property</h2>
          <p>
            Guard, its name, logo, interface and codebase are owned by Quadton and its licensors. These Terms grant you a limited, revocable, non-exclusive, non-transferable right to use the Service for its intended purpose. No ownership is transferred. Third-party components remain under their respective licences.
          </p>

          <h2>11. Availability, changes and termination</h2>
          <p>
            The Service is provided without uptime guarantees. We may modify, suspend or discontinue features, and may restrict or terminate access for violations of these Terms or to protect the Service or third parties. We will make reasonable efforts to give notice of material changes. You may stop using the Service at any time and remove the bot from your server.
          </p>

          <h2>12. Disclaimers</h2>
          <p>
            To the maximum extent permitted by law, the Service is provided “as is” and “as available”, without warranties of any kind, whether express or implied, including warranties of merchantability, fitness for a particular purpose, accuracy, security or non-infringement. Quadton does not warrant that the Service will be uninterrupted, error-free or that it will detect every threat.
          </p>

          <h2>13. Limitation of liability</h2>
          <p>
            To the maximum extent permitted by law, Quadton will not be liable for indirect, incidental, special, consequential, exemplary or punitive damages, or for loss of profits, data, goodwill or business opportunities, arising out of or relating to the Service. Quadton&apos;s aggregate liability for any claim relating to the Service will not exceed the greater of the amount you paid Quadton for the Service in the 12 months before the claim or EUR 50. Some jurisdictions do not allow certain limitations, so parts of this section may not apply to you.
          </p>

          <h2>14. Indemnity</h2>
          <p>
            You agree to indemnify and hold harmless Quadton from claims, damages and expenses arising from your misuse of the Service, your server configuration, your violation of these Terms, Discord&apos;s rules or applicable law, or your infringement of third-party rights.
          </p>

          <h2>15. Changes to these Terms</h2>
          <p>
            We may update these Terms from time to time. The “Last updated” date will be revised, and material changes will be announced in the changelog or dashboard where appropriate. Continued use after changes take effect constitutes acceptance.
          </p>

          <h2>16. Governing law</h2>
          <p>
            These Terms are governed by the laws applicable at Quadton&apos;s principal place of business, without regard to conflict-of-law rules. Mandatory consumer protections in your country of residence continue to apply.
          </p>

          <h2>17. Contact</h2>
          <p>Questions about these Terms can be raised through the Support page or the Guard repository at github.com/quadton/guard.</p>
        </Prose>
      </div>
    </>
  );
}
