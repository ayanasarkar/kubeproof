import { Link, NavLink, Outlet } from "react-router-dom";
import { USE_MOCK } from "../api";
import { Logo } from "../landing/shared";
import ThemeToggle from "./ThemeToggle";

const link = ({ isActive }: { isActive: boolean }) =>
  `rounded-md px-3 py-2 text-sm ${isActive ? "bg-subtle text-ink" : "text-muted hover:text-ink"}`;

export default function Shell() {
  return (
    <div className="min-h-screen md:grid md:grid-cols-[220px_1fr]">
      <aside className="flex items-center gap-4 border-b border-line px-4 py-3 md:flex-col md:items-stretch md:border-r md:border-b-0 md:py-6">
        <Link to="/" className="md:mb-6 md:px-3"><Logo /></Link>
        <nav className="flex gap-1 md:flex-col">
          <NavLink to="/analyze" className={link}>Analyze</NavLink>
          <NavLink to="/findings" className={link}>Findings</NavLink>
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="flex items-center justify-end gap-3 border-b border-line px-4 py-2 text-sm text-muted sm:px-8">
          {USE_MOCK ? "Showing sample data" : "Using the local backend"}
          <ThemeToggle />
        </header>
        <main className="mx-auto max-w-[1100px] px-4 py-6 sm:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
