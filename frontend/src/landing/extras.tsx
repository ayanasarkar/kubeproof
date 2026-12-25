import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { reducedMotion } from "./motion";

const COLS = 10;
const ROWS = 8;

/** Squares bloom out from the middle of a card when the pointer is over it. */
export function Bloom({ className = "", children }: { className?: string; children: ReactNode }) {
  return (
    <div className={`bloom relative ${className}`}>
      <div className="absolute inset-0 grid grid-cols-10 grid-rows-8 overflow-hidden" aria-hidden="true">
        {Array.from({ length: COLS * ROWS }, (_, i) => {
          const distance = Math.hypot((i % COLS) - (COLS - 1) / 2, Math.floor(i / COLS) - (ROWS - 1) / 2);
          return <i key={i} className="bloom-cell bg-accent/12" style={{ transitionDelay: `${Math.round(distance * 40)}ms` }} />;
        })}
      </div>
      <div className="relative">{children}</div>
    </div>
  );
}

/** Words light up one by one as the line scrolls into view. */
export function ScrollFill({ text, className }: { text: string; className: string }) {
  const ref = useRef<HTMLHeadingElement>(null);
  const words = text.split(" ");
  const [lit, setLit] = useState(() => (reducedMotion() ? words.length : 0));

  useEffect(() => {
    if (reducedMotion()) return;
    const onScroll = () => {
      if (!ref.current) return;
      const risen = window.innerHeight - ref.current.getBoundingClientRect().top - 60;
      setLit(Math.max(0, Math.min(words.length, Math.ceil((risen / 220) * words.length))));
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, [words.length]);

  return (
    <h2 ref={ref} className={className}>
      {words.map((word, i) => (
        <span key={i} className={`motion-safe:transition-opacity motion-safe:duration-200 ${i < lit ? "opacity-100" : "opacity-25"}`}>
          {word}{" "}
        </span>
      ))}
    </h2>
  );
}

/** Tabs with one marker that slides to the chosen tab. */
export function Tabs<T extends string>({ tabs, value, onChange, dark = false }: {
  tabs: [T, string][];
  value: T;
  onChange: (key: T) => void;
  dark?: boolean;
}) {
  const row = useRef<HTMLDivElement>(null);
  const [marker, setMarker] = useState({ left: 0, width: 0 });

  useLayoutEffect(() => {
    const measure = () => {
      const chosen = row.current?.querySelector<HTMLElement>('[aria-pressed="true"]');
      if (chosen) setMarker({ left: chosen.offsetLeft, width: chosen.offsetWidth });
    };
    measure();
    document.fonts?.ready.then(measure);
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [value]);

  return (
    <div ref={row} className="relative flex gap-6">
      {tabs.map(([key, label]) => (
        <button key={key} type="button" aria-pressed={value === key} onClick={() => onChange(key)}
          className={`py-2 font-pixel text-sm ${value === key ? (dark ? "text-white" : "") : dark ? "text-white/55 hover:text-white" : "text-muted hover:text-ink"}`}>
          {label}
        </button>
      ))}
      <i className="absolute bottom-0 h-[3px] bg-accent motion-safe:transition-all motion-safe:duration-300 motion-safe:ease-[steps(6)]" style={marker} aria-hidden="true" />
    </div>
  );
}
