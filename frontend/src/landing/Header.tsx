import { Compass, Layers } from "lucide-react";
import { useSyncExternalStore, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";
import { AshGlowNavbar } from "../components/ui/ash-glow-navbar";
import ThemeToggle from "../components/ThemeToggle";

const show = (id: string) => document.getElementById(id)?.scrollIntoView();

// is this section the one the reader is looking at now?
function onScreen(selector: string) {
  const box = document.querySelector(selector)?.getBoundingClientRect();
  const line = window.innerHeight * 0.4;
  return !!box && box.top <= line && box.bottom > line;
}

/** How deep the fade should be (0 at the top, 1 after 200px) and which tab to light. */
function scrollState() {
  const depth = Math.round(Math.min(1, window.scrollY / 200) * 20) / 20;
  const tab = onScreen("section[aria-label^='How a leaked']") || onScreen("#how") ? "how" : onScreen("#product") ? "findings" : "";
  return `${depth}:${tab}`;
}

function watchScroll(changed: () => void) {
  window.addEventListener("scroll", changed, { passive: true });
  window.addEventListener("resize", changed);
  return () => {
    window.removeEventListener("scroll", changed);
    window.removeEventListener("resize", changed);
  };
}

// KubeProof's own mark, in place of the demo's
const mark = (
  <span className="flex flex-col gap-[3px]" aria-hidden="true">
    <i className="h-[3px] w-[18px] bg-current" />
    <i className="h-[3px] w-3 bg-accent" />
    <i className="h-[3px] w-[18px] bg-current" />
  </span>
);

// The phone menu lists the page's sections where the demo had its own buttons
const SECTIONS = [
  { id: "product", label: "Product" },
  { id: "developers", label: "Developers" },
  { id: "roadmap", label: "Roadmap" },
  { id: "faq", label: "Questions" },
];

/** kilo/ui's Ash Glow Navbar design (Compact Center, Retro Sharp) with KubeProof's content. */
export default function Header() {
  const navigate = useNavigate();
  const [depth, tab] = useSyncExternalStore(watchScroll, scrollState).split(":");

  // Enter in the search box opens Findings with that text already filled in
  function search(event: KeyboardEvent) {
    const input = event.target as HTMLInputElement;
    if (event.key === "Enter" && input.type === "search") navigate(`/findings?q=${encodeURIComponent(input.value)}`);
  }

  return (
    <div onKeyDown={search}>
      <AshGlowNavbar
        variant="compact"
        edges="sharp"
        glowHeight={128}
        // soft at the top of the page, full black once you scroll
        glowIntensity={0.35 + 0.7 * Number(depth)}
        ashSurface="#191a1d"
        accentColor="#e8590c"
        brandName="KubeProof"
        brandMark={mark}
        segments={[
          { id: "how", label: "How it works", icon: <Compass className="h-3.5 w-3.5 text-accent" aria-hidden="true" /> },
          { id: "findings", label: "Findings", icon: <Layers className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" /> },
        ]}
        activeSegment={tab}
        onSegmentChange={(id) => (id === "how" ? show("how") : navigate("/findings"))}
        searchPlaceholder="Search findings"
        actions={SECTIONS.map((section) => ({ ...section, onClick: () => show(section.id) }))}
        ctaLabel="Analyze"
        ctaBadge="token"
        onCtaClick={() => navigate("/analyze")}
        // Hides the demo avatar in the phone menu (there is no prop for it), and
        // narrows the search between 760 and 799px, where the bar would be clipped.
        className="z-40 [&_[aria-label^=Account]]:hidden min-[760px]:max-[799px]:[&_label]:w-[170px]"
      />
      {/* the compact bar has no theme switch, so ours floats on its own */}
      <div className="fixed right-3 bottom-3 z-40 lg:top-3 lg:bottom-auto">
        <ThemeToggle />
      </div>
    </div>
  );
}
