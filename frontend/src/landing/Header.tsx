import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import ThemeToggle from "../components/ThemeToggle";
import { Logo, solid, wrap } from "./shared";

const LINKS = [
  ["How it works", "#how"],
  ["Product", "#product"],
  ["Developers", "#developers"],
  ["Roadmap", "#roadmap"],
  ["Questions", "#faq"],
  ["Findings", "/findings"],
];

/** Links on wide screens. The menu button is there at every screen width. */
export default function Header() {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", onKey);
    document.body.style.overflow = "hidden";
    return () => {
      window.removeEventListener("keydown", onKey);
      document.body.style.overflow = "";
    };
  }, [open]);

  const bar = "absolute left-0 h-0.5 w-5 bg-ink motion-safe:transition-all motion-safe:duration-300";

  return (
    <header className="sticky top-0 z-20 border-b-2 border-ink bg-bg">
      <nav className={`${wrap} flex h-16 items-center gap-3`}>
        <a href="#top" className="mr-auto flex"><Logo /></a>
        <div className="mr-4 hidden gap-7 font-pixel text-sm xl:flex">
          {LINKS.slice(0, 4).map(([name, href]) => (
            <a key={href} href={href} className="py-2 text-muted hover:text-ink hover:underline hover:decoration-accent hover:decoration-[3px] hover:underline-offset-8">{name}</a>
          ))}
        </div>
        <ThemeToggle />
        <Link to="/analyze" className={`${solid} h-10`}>Analyze<span className="hidden sm:inline">&nbsp;a credential</span></Link>
        <button type="button" className="px px-press m-[3px] flex h-10 items-center gap-3 px-3 font-pixel text-sm"
          aria-expanded={open} aria-controls="menu" aria-label={open ? "Close menu" : "Open menu"} onClick={() => setOpen(!open)}>
          <span className="hidden md:inline">Menu</span>
          <span className="relative block h-3.5 w-5" aria-hidden="true">
            <i className={`${bar} ${open ? "top-1.5 rotate-45" : "top-0"}`} />
            <i className={`${bar} top-1.5 ${open ? "opacity-0" : ""}`} />
            <i className={`${bar} ${open ? "top-1.5 -rotate-45" : "top-3"}`} />
          </span>
        </button>
      </nav>

      <div className={`fixed inset-x-0 top-16 bottom-0 bg-black/40 motion-safe:transition-all motion-safe:duration-300 ${open ? "visible opacity-100" : "invisible opacity-0"}`}
        onClick={() => setOpen(false)} />
      <div id="menu" className={`fixed top-16 right-0 bottom-0 w-full overflow-y-auto border-l-2 border-ink bg-bg motion-safe:transition-all motion-safe:duration-300 sm:w-[440px] ${open ? "visible translate-x-0" : "invisible translate-x-full"}`}>
        {LINKS.map(([name, href], i) => {
          // each row steps in a little after the one above it
          const props = {
            onClick: () => setOpen(false),
            style: { transitionDelay: open ? `${80 + i * 50}ms` : "0ms" },
            className: `block border-b-2 border-line px-8 py-5 font-pixel text-[22px] hover:bg-accent hover:text-on-accent motion-safe:transition-[translate,opacity] motion-safe:duration-200 motion-safe:ease-[steps(4)] ${open ? "translate-x-0 opacity-100" : "translate-x-10 opacity-0"}`,
          };
          return href.startsWith("#") ? <a key={href} href={href} {...props}>{name}</a> : <Link key={href} to={href} {...props}>{name}</Link>;
        })}
      </div>
    </header>
  );
}
