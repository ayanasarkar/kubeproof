// The opening animation: a pixel cluster drops in, one node turns out to have
// leaked a credential, and the screen dissolves into the page.
import { useEffect, useState } from "react";
import Cluster from "./pixel";

const PLAY_MS = 3000;
const EXIT_MS = 750;
const BLOCKS = 16;
const CAPTIONS = ["Reading the token", "Checking the signature", "Owner found: staging-1"];

/** Play once per visit. Skipped for reduced motion and links to a section. */
export function shouldPlayIntro() {
  if (window.location.hash || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return false;
  try {
    return !sessionStorage.getItem("intro");
  } catch {
    return true;
  }
}

export default function Intro({ exiting, onExit, onDone }: { exiting: boolean; onExit: () => void; onDone: () => void }) {
  const [blocks, setBlocks] = useState(0);

  useEffect(() => {
    if (exiting) return;
    const bar = setInterval(() => setBlocks((n) => Math.min(BLOCKS, n + 1)), 160);
    const end = setTimeout(onExit, PLAY_MS);
    window.addEventListener("keydown", onExit);
    return () => {
      clearInterval(bar);
      clearTimeout(end);
      window.removeEventListener("keydown", onExit);
    };
  }, [exiting, onExit]);

  useEffect(() => {
    if (!exiting) return;
    const timer = setTimeout(() => {
      try {
        sessionStorage.setItem("intro", "seen");
      } catch {
        // Storage can be blocked. The intro then plays again next time.
      }
      onDone();
    }, EXIT_MS);
    return () => clearTimeout(timer);
  }, [exiting, onDone]);

  return (
    <div onClick={onExit} className={`intro fixed inset-0 z-50 ${exiting ? "intro-exit" : ""}`}>
      {/* the background is made of squares so it can dissolve */}
      <div className="absolute inset-0 grid grid-cols-8 grid-rows-12 sm:grid-cols-12 sm:grid-rows-8" aria-hidden="true">
        {Array.from({ length: 96 }, (_, i) => (
          <i key={i} className="cell bg-bg shadow-[0_0_0_1px_var(--color-bg)]" style={{ animationDelay: `${((i * 37) % 96) / 200}s` }} />
        ))}
      </div>
      <div className="intro-art relative grid h-full place-items-center px-5">
        <div className="w-[min(100%,660px,95vh)] text-center">
          <Cluster intro />
          <p className="mt-5 font-pixel text-3xl">KubeProof</p>
          <div className="mt-4 flex justify-center gap-1" aria-hidden="true">
            {Array.from({ length: BLOCKS }, (_, i) => <i key={i} className={`size-2.5 ${i < blocks ? "bg-accent" : "bg-line"}`} />)}
          </div>
          <p className="mt-4 font-pixel text-sm text-muted" role="status">{CAPTIONS[blocks < 7 ? 0 : blocks < 13 ? 1 : 2]}</p>
        </div>
      </div>
      <button type="button" className="intro-art px m-[3px] absolute right-4 bottom-4 bg-bg px-4 py-2 font-pixel text-sm [--edge:var(--color-line)]">Skip</button>
    </div>
  );
}
