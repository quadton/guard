"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { X, CheckCircle2, AlertTriangle, Info } from "lucide-react";
import { errorMessage, get, post } from "@/lib/api";
import type { GuildDetail, MeResponse, UserGuild } from "@/lib/types";
import { cn } from "@/lib/format";

// --------------------------------------------------------------------- theme --
type Theme = "dark" | "light";

interface ThemeCtx {
  theme: Theme;
  accent: string;
  setTheme: (t: Theme) => void;
  toggleTheme: () => void;
  setAccent: (a: string) => void;
}

const ThemeContext = createContext<ThemeCtx | null>(null);

export const ACCENTS = [
  { id: "signal", label: "Signal", swatch: "#c8f04e" },
  { id: "cyan", label: "Cyan", swatch: "#38d6e8" },
  { id: "amber", label: "Amber", swatch: "#f7b845" },
  { id: "violet", label: "Violet", swatch: "#a78bfa" },
  { id: "rose", label: "Rose", swatch: "#fb7185" },
];

export function useTheme(): ThemeCtx {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error("useTheme must be used inside Providers");
  return ctx;
}

// --------------------------------------------------------------------- toast --
interface ToastItem {
  id: number;
  title: string;
  description?: string;
  tone: "ok" | "danger" | "info";
}

interface ToastCtx {
  toast: (t: { title: string; description?: string; tone?: ToastItem["tone"] }) => void;
  success: (title: string, description?: string) => void;
  failure: (title: string, err?: unknown) => void;
}

const ToastContext = createContext<ToastCtx | null>(null);

export function useToast(): ToastCtx {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used inside Providers");
  return ctx;
}

// ------------------------------------------------------------------- session --
interface SessionCtx {
  me: MeResponse | null;
  loading: boolean;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
  devLogin: () => Promise<void>;
}

const SessionContext = createContext<SessionCtx | null>(null);

export function useSession(): SessionCtx {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used inside Providers");
  return ctx;
}

// --------------------------------------------------------------------- guild --
interface GuildCtx {
  guilds: UserGuild[];
  guildId: string | null;
  setGuildId: (id: string) => void;
  detail: GuildDetail | null;
  detailLoading: boolean;
  detailError: string | null;
  refreshDetail: () => void;
  live: { connected: boolean; version: number; lastType: string };
}

const GuildContext = createContext<GuildCtx | null>(null);

export function useGuild(): GuildCtx {
  const ctx = useContext(GuildContext);
  if (!ctx) throw new Error("useGuild must be used inside Providers");
  return ctx;
}

// ------------------------------------------------------------------ provider --
export function Providers({ children }: { children: React.ReactNode }) {
  // Theme
  const [theme, setThemeState] = useState<Theme>("dark");
  const [accent, setAccentState] = useState<string>("signal");

  useEffect(() => {
    try {
      const t = localStorage.getItem("guard_theme");
      if (t === "light" || t === "dark") setThemeState(t);
      const a = localStorage.getItem("guard_accent");
      if (a) setAccentState(a);
    } catch {
      /* ignore */
    }
  }, []);

  const applyTheme = useCallback((t: Theme) => {
    setThemeState(t);
    document.documentElement.classList.toggle("light", t === "light");
    try {
      localStorage.setItem("guard_theme", t);
    } catch {
      /* ignore */
    }
  }, []);

  const setAccent = useCallback((a: string) => {
    setAccentState(a);
    document.documentElement.dataset.accent = a;
    try {
      localStorage.setItem("guard_accent", a);
    } catch {
      /* ignore */
    }
  }, []);

  const themeValue = useMemo<ThemeCtx>(
    () => ({
      theme,
      accent,
      setTheme: applyTheme,
      toggleTheme: () => applyTheme(theme === "dark" ? "light" : "dark"),
      setAccent,
    }),
    [theme, accent, applyTheme, setAccent],
  );

  // Toasts
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastSeq = useRef(0);
  const dismiss = useCallback((id: number) => setToasts((list) => list.filter((t) => t.id !== id)), []);
  const toast = useCallback(
    (t: { title: string; description?: string; tone?: ToastItem["tone"] }) => {
      const id = ++toastSeq.current;
      setToasts((list) => [...list.slice(-3), { id, title: t.title, description: t.description, tone: t.tone ?? "info" }]);
      setTimeout(() => dismiss(id), 5000);
    },
    [dismiss],
  );
  const toastValue = useMemo<ToastCtx>(
    () => ({
      toast,
      success: (title, description) => toast({ title, description, tone: "ok" }),
      failure: (title, err) => toast({ title, description: errorMessage(err), tone: "danger" }),
    }),
    [toast],
  );

  // Session
  const [me, setMe] = useState<MeResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const data = await get<MeResponse>("/auth/me");
      setMe(data);
    } catch {
      setMe(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    const onUnauthorized = () => setMe(null);
    window.addEventListener("guard:unauthorized", onUnauthorized);
    return () => window.removeEventListener("guard:unauthorized", onUnauthorized);
  }, []);

  const logout = useCallback(async () => {
    try {
      await post("/auth/logout");
    } catch {
      /* session may already be gone */
    }
    setMe(null);
  }, []);

  const devLogin = useCallback(async () => {
    await post("/auth/dev-login");
    await refresh();
  }, [refresh]);

  const sessionValue = useMemo<SessionCtx>(() => ({ me, loading, refresh, logout, devLogin }), [me, loading, refresh, logout, devLogin]);

  // Guild
  const guilds = useMemo(() => me?.guilds ?? [], [me]);
  const [guildId, setGuildIdState] = useState<string | null>(null);
  const [detail, setDetail] = useState<GuildDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detailTick, setDetailTick] = useState(0);
  const [live, setLive] = useState<{ connected: boolean; version: number; lastType: string }>({ connected: false, version: 0, lastType: "" });

  // Choose a guild: persisted choice if still accessible, else first one that has Guard.
  useEffect(() => {
    if (!me) {
      setGuildIdState(null);
      return;
    }
    setGuildIdState((current) => {
      let saved: string | null = null;
      try {
        saved = localStorage.getItem("guard_guild");
      } catch {
        /* ignore */
      }
      if (current && guilds.some((g) => g.guild_id === current)) return current;
      if (saved && guilds.some((g) => g.guild_id === saved)) return saved;
      const preferred = guilds.find((g) => g.bot_present) ?? guilds[0];
      return preferred ? preferred.guild_id : null;
    });
  }, [me, guilds]);

  const setGuildId = useCallback((id: string) => {
    setGuildIdState(id);
    setDetail(null);
    try {
      localStorage.setItem("guard_guild", id);
    } catch {
      /* ignore */
    }
  }, []);

  const refreshDetail = useCallback(() => setDetailTick((t) => t + 1), []);

  useEffect(() => {
    if (!guildId || !me) return;
    let cancelled = false;
    setDetailLoading(true);
    get<GuildDetail>(`/guilds/${guildId}`)
      .then((d) => {
        if (cancelled) return;
        setDetail(d);
        setDetailError(null);
        if (d.settings?.accent_color) {
          setAccentState(d.settings.accent_color);
          document.documentElement.dataset.accent = d.settings.accent_color;
          try {
            localStorage.setItem("guard_accent", d.settings.accent_color);
          } catch {
            /* ignore */
          }
        }
      })
      .catch((e) => {
        if (!cancelled) setDetailError(errorMessage(e));
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [guildId, me, detailTick]);

  // Live WebSocket for the selected guild.
  useEffect(() => {
    if (!guildId || !me) {
      setLive({ connected: false, version: 0, lastType: "" });
      return;
    }
    let closed = false;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const schedule = (ms: number) => {
      if (closed) return;
      timer = setTimeout(connect, ms);
    };

    const connect = async () => {
      if (closed) return;
      try {
        const { ticket } = await post<{ ticket: string }>("/auth/ws-ticket");
        if (closed) return;
        const proto = window.location.protocol === "https:" ? "wss" : "ws";
        const wsBase = (process.env.NEXT_PUBLIC_WS_URL || "").trim();
        const wsUrl = wsBase ? `${wsBase}${wsBase.includes("?") ? "&" : "?"}ticket=${encodeURIComponent(ticket)}` : `${proto}://${window.location.host}/api/v1/ws?ticket=${encodeURIComponent(ticket)}`;
        ws = new WebSocket(wsUrl);
        ws.onopen = () => {
          attempt = 0;
          ws?.send(JSON.stringify({ type: "subscribe", guild_id: guildId }));
          setLive((l) => ({ ...l, connected: true }));
        };
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(String(ev.data));
            if (!msg || typeof msg !== "object") return;
            if (msg.type === "hello" || msg.type === "subscribed" || msg.type === "pong") return;
            if (msg.type === "error") return;
            setLive((l) => ({ connected: l.connected, version: l.version + 1, lastType: String(msg.type || "") }));
          } catch {
            /* ignore malformed frames */
          }
        };
        ws.onclose = () => {
          setLive((l) => ({ ...l, connected: false }));
          attempt = Math.min(attempt + 1, 6);
          schedule(Math.min(1500 * attempt, 8000));
        };
        ws.onerror = () => {
          try {
            ws?.close();
          } catch {
            /* ignore */
          }
        };
      } catch {
        setLive((l) => ({ ...l, connected: false }));
        attempt = Math.min(attempt + 1, 6);
        schedule(Math.min(2000 * attempt, 8000));
      }
    };

    connect();
    return () => {
      closed = true;
      if (timer) clearTimeout(timer);
      try {
        ws?.close();
      } catch {
        /* ignore */
      }
    };
  }, [guildId, me]);

  const guildValue = useMemo<GuildCtx>(
    () => ({ guilds, guildId, setGuildId, detail, detailLoading, detailError, refreshDetail, live }),
    [guilds, guildId, setGuildId, detail, detailLoading, detailError, refreshDetail, live],
  );

  return (
    <ThemeContext.Provider value={themeValue}>
      <ToastContext.Provider value={toastValue}>
        <SessionContext.Provider value={sessionValue}>
          <GuildContext.Provider value={guildValue}>
            {children}
            <div className="pointer-events-none fixed bottom-4 right-4 z-[100] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2">
              {toasts.map((t) => (
                <div
                  key={t.id}
                  role="status"
                  className={cn(
                    "pointer-events-auto flex items-start gap-3 rounded-xl border bg-surface p-3.5 shadow-pop animate-fade-in",
                    t.tone === "ok" && "border-ok/40",
                    t.tone === "danger" && "border-danger/40",
                    t.tone === "info" && "border-line",
                  )}
                >
                  {t.tone === "ok" ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-ok" />
                  ) : t.tone === "danger" ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-danger" />
                  ) : (
                    <Info className="mt-0.5 h-4 w-4 shrink-0 text-info" />
                  )}
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-medium">{t.title}</p>
                    {t.description && <p className="mt-0.5 text-xs leading-relaxed text-muted">{t.description}</p>}
                  </div>
                  <button onClick={() => dismiss(t.id)} className="rounded p-1 text-faint hover:text-fg" aria-label="Dismiss notification">
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </GuildContext.Provider>
        </SessionContext.Provider>
      </ToastContext.Provider>
    </ThemeContext.Provider>
  );
}
