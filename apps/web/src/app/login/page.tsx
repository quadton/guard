"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowRight, ArrowLeft, LogIn, ShieldCheck, Terminal } from "lucide-react";
import { GuardLogo, GuardMark } from "@/components/brand";
import { Alert, Button, Spinner } from "@/components/ui";
import { useSession, useToast } from "@/components/providers";
import { get } from "@/lib/api";

const ERROR_TEXT: Record<string, string> = {
  oauth_not_configured: "Discord OAuth2 is not configured on this deployment. Set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET, or use the development login if it is enabled.",
  oauth_failed: "Discord sign-in did not complete. Please try again.",
  access_denied: "The Discord authorization was cancelled.",
  invalid_state: "The sign-in attempt expired. Please try again.",
  state_mismatch: "The sign-in attempt could not be verified. Please try again.",
};

interface AuthFlags {
  oauth_enabled: boolean;
  dev_login_enabled: boolean;
}

function LoginInner() {
  const { me, loading, devLogin } = useSession();
  const { failure } = useToast();
  const router = useRouter();
  const params = useSearchParams();
  const [busy, setBusy] = useState(false);
  const [started, setStarted] = useState(false);
  const [flags, setFlags] = useState<AuthFlags | null>(null);
  const [flagsError, setFlagsError] = useState(false);
  const errorCode = params.get("error");
  const nextParam = params.get("next") || "/dashboard";
  const next = nextParam.startsWith("/") && !nextParam.startsWith("//") ? nextParam : "/dashboard";

  useEffect(() => {
    if (me && !busy && !started) router.replace(next);
  }, [me, busy, started, router, next]);

  useEffect(() => {
    if (me) return;
    get<AuthFlags>("/auth/config")
      .then((f) => setFlags(f))
      .catch(() => setFlagsError(true));
  }, [me]);

  const onDevLogin = async () => {
    setBusy(true);
    try {
      await devLogin();
      router.replace(next);
    } catch (e) {
      failure("Dev login failed", e);
    } finally {
      setBusy(false);
    }
  };

  const oauthEnabled = flags?.oauth_enabled ?? true;
  const devEnabled = flags?.dev_login_enabled ?? false;

  return (
    <div className="relative flex min-h-screen flex-col overflow-hidden">
      <div className="dot-grid dot-fade pointer-events-none absolute inset-0 opacity-60" aria-hidden />
      <header className="relative mx-auto flex w-full max-w-6xl items-center justify-between px-5 py-6 sm:px-8">
        <GuardLogo href="/" />
        <Link href="/" className="inline-flex items-center gap-1.5 text-sm text-muted transition-colors hover:text-fg">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to site
        </Link>
      </header>

      <main className="relative flex flex-1 items-center justify-center px-5 py-10 sm:px-8">
        <div className="w-full max-w-md">
          <div className="panel relative overflow-hidden p-7 shadow-pop sm:p-8">
            <div className="pointer-events-none absolute -right-16 -top-16 h-48 w-48 rounded-full bg-accent/[0.08] blur-3xl" aria-hidden />
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-surface-2">
              <GuardMark className="h-7 w-7 text-fg" />
            </div>
            <h1 className="mt-5 text-2xl font-semibold tracking-[-0.025em]">Sign in to Guard</h1>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Use your Discord account. Guard only requests <span className="mono text-xs text-fg">identify</span> and <span className="mono text-xs text-fg">guilds</span> — we never see your password, email or token.
            </p>

            {errorCode && (
              <Alert tone="warn" className="mt-5">
                {ERROR_TEXT[errorCode] ?? "Sign-in could not be completed. Please try again."}
              </Alert>
            )}

            {loading ? (
              <div className="mt-7 flex items-center gap-2 text-sm text-muted">
                <Spinner /> Checking your session…
              </div>
            ) : me ? (
              <div className="mt-7 space-y-4">
                <div className="flex items-center gap-3 rounded-xl border border-line bg-surface-2/60 p-3.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-full bg-accent/15 text-sm font-semibold text-accent">
                    {(me.user.global_name || me.user.username).slice(0, 2).toUpperCase()}
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium">{me.user.global_name || me.user.username}</p>
                    <p className="truncate text-xs text-muted">@{me.user.username}</p>
                  </div>
                </div>
                <Link href={next} className="block">
                  <Button variant="primary" className="w-full" size="lg">
                    Open dashboard <ArrowRight className="h-4 w-4" />
                  </Button>
                </Link>
              </div>
            ) : (
              <div className="mt-7 space-y-3">
                {flags === null && !flagsError && (
                  <div className="flex items-center gap-2 text-sm text-muted">
                    <Spinner /> Loading sign-in options…
                  </div>
                )}
                {flagsError && !flags && (
                  <Alert tone="warn">
                    Could not read the sign-in configuration from the API. You can still try{" "}
                    <a href="/api/v1/auth/login" className="underline underline-offset-4">
                      Discord sign-in
                    </a>
                    .
                  </Alert>
                )}
                {flags && (
                  <>
                    {oauthEnabled ? (
                      <a
                        href="/api/v1/auth/login"
                        className="block"
                        onClick={() => {
                          setStarted(true);
                        }}
                      >
                        <Button variant="primary" size="lg" className="w-full">
                          <LogIn className="h-4 w-4" /> Continue with Discord
                        </Button>
                      </a>
                    ) : (
                      <Alert tone="warn" title="Discord sign-in is not configured">
                        Set <span className="mono">DISCORD_CLIENT_ID</span>, <span className="mono">DISCORD_CLIENT_SECRET</span> and <span className="mono">DISCORD_REDIRECT_URL</span> on the API to enable OAuth2.
                      </Alert>
                    )}
                    {oauthEnabled && (
                      <p className="text-center text-[0.6875rem] leading-relaxed text-faint">
                        You will be redirected to Discord and returned to this dashboard. Only servers where you have Administrator or Manage Server appear.
                      </p>
                    )}
                    {devEnabled && (
                      <div className="rounded-xl border border-dashed border-line p-3">
                        <p className="text-[0.6875rem] leading-relaxed text-muted">
                          <span className="font-medium text-fg">Development login is enabled.</span> <span className="mono">GUARD_DEV_LOGIN</span> creates a real session for the seeded operator account. Use it only for local development.
                        </p>
                        <Button variant="outline" size="sm" className="mt-2.5 w-full" loading={busy} onClick={onDevLogin}>
                          Continue as demo operator
                        </Button>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>

          <div className="mt-5 grid gap-2 text-xs text-muted">
            <p className="flex items-center gap-2">
              <ShieldCheck className="h-3.5 w-3.5 text-accent" /> Sessions are httpOnly and CSRF-protected. Log out any time from the dashboard.
            </p>
            <p className="flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-accent" /> Self-hosting? Follow the documentation to configure OAuth2 in two minutes.
            </p>
          </div>
          <p className="mt-6 text-center text-xs text-faint">
            By signing in you agree to the <Link href="/terms" className="underline underline-offset-4 hover:text-fg">Terms</Link> and acknowledge the{" "}
            <Link href="/privacy" className="underline underline-offset-4 hover:text-fg">Privacy Policy</Link>.
          </p>
        </div>
      </main>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center">
          <Spinner />
        </div>
      }
    >
      <LoginInner />
    </Suspense>
  );
}
