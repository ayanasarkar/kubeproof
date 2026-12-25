import { useState, type MouseEvent } from "react";
import { flushSync } from "react-dom";

const isDark = () => document.documentElement.classList.contains("dark");

/** Switches between light and dark, and remembers the choice. */
export default function ThemeToggle({ className = "" }: { className?: string }) {
  const [dark, setDark] = useState(isDark);

  function toggle(event: MouseEvent) {
    const next = !isDark();
    const root = document.documentElement;
    const apply = () => {
      root.classList.toggle("dark", next);
      flushSync(() => setDark(next));
      try {
        localStorage.setItem("theme", next ? "dark" : "light");
      } catch {
        // Storage can be blocked. The theme still changes for this visit.
      }
    };
    root.style.setProperty("--x", `${event.clientX}px`);
    root.style.setProperty("--y", `${event.clientY}px`);
    if (document.startViewTransition) document.startViewTransition(apply);
    else apply();
  }

  return (
    <button type="button" onClick={toggle} aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
      className={`grid size-10 shrink-0 place-items-center px px-press m-[3px] bg-panel text-ink [--edge:var(--color-line)] ${className}`}>
      <svg viewBox="0 0 24 24" className="size-[18px]" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        {dark ? (
          <>
            <circle cx="12" cy="12" r="4" />
            <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
          </>
        ) : (
          <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z" />
        )}
      </svg>
    </button>
  );
}
