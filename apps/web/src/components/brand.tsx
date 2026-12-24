import Link from "next/link";
import { cn } from "@/lib/format";

/**
 * Official Guard shield mark (white shield outline with circuit traces).
 * Rendered from the supplied brand artwork so it inherits currentColor and stays
 * crisp at every size. Source vector lives at /public/brand/guard-mark.svg.
 */
export function GuardMark({ className, title = "Guard" }: { className?: string; title?: string }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" role="img" aria-label={title} className={cn("h-8 w-8", className)}>
      <title>{title}</title>
      <path
        d="M32 4.2C27.4 8.4 20.6 11.3 11.4 12.7V31.2C11.4 44.4 19.6 53.3 32 59.8C44.4 53.3 52.6 44.4 52.6 31.2V12.7C43.4 11.3 36.6 8.4 32 4.2Z"
        stroke="currentColor"
        strokeWidth="3.4"
        strokeLinejoin="round"
      />
      <g stroke="currentColor" strokeWidth="2.1" strokeLinecap="round">
        <path d="M28 20V25L24.2 28.8" />
        <path d="M36 20V25L39.8 28.8" />
        <path d="M21.4 26.2V34.4L24.6 37.6" />
        <path d="M42.6 26.2V34.4L39.4 37.6" />
        <path d="M28 34.6V50.4" />
        <path d="M36 34.6V50.4" />
        <path d="M28 46L25.4 48.6" />
        <path d="M36 46L38.6 48.6" />
      </g>
      <g fill="currentColor">
        <circle cx="28" cy="19.4" r="2.1" />
        <circle cx="36" cy="19.4" r="2.1" />
        <circle cx="23.6" cy="29.4" r="2.1" />
        <circle cx="40.4" cy="29.4" r="2.1" />
        <circle cx="21.4" cy="25.6" r="2.1" />
        <circle cx="42.6" cy="25.6" r="2.1" />
        <circle cx="25.1" cy="38.1" r="2.1" />
        <circle cx="38.9" cy="38.1" r="2.1" />
        <circle cx="28" cy="51" r="2.1" />
        <circle cx="36" cy="51" r="2.1" />
        <circle cx="24.7" cy="49.3" r="2" />
        <circle cx="39.3" cy="49.3" r="2" />
      </g>
    </svg>
  );
}

export function GuardLogo({
  href = "/",
  showText = true,
  size = "md",
  className,
}: {
  href?: string | null;
  showText?: boolean;
  size?: "sm" | "md" | "lg";
  className?: string;
}) {
  const mark = size === "sm" ? "h-7 w-7" : size === "lg" ? "h-11 w-11" : "h-8 w-8";
  const text = size === "sm" ? "text-base" : size === "lg" ? "text-2xl" : "text-lg";
  const inner = (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <GuardMark className={cn(mark, "text-fg")} />
      {showText && (
        <span className="flex flex-col leading-none">
          <span className={cn("font-semibold tracking-[-0.02em]", text)}>Guard</span>
          {size !== "sm" && <span className="eyebrow mt-1 text-[0.6rem] tracking-[0.2em] text-faint">by Quadton</span>}
        </span>
      )}
    </span>
  );
  if (!href) return inner;
  return (
    <Link href={href} className="rounded-lg" aria-label="Guard home">
      {inner}
    </Link>
  );
}
