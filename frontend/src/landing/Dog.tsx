// Sniff, the guide dog. It walks along the bottom of the page as you scroll,
// says what each part is, and takes you to the next one when you select it.
import { useEffect, useRef, useState } from "react";
import { SIT, STEP_A, STEP_B } from "./dogFrames";
import { reducedMotion } from "./motion";

const STOPS = [
  ["top", "Woof. I'm Sniff. Select me for a tour."],
  ["how", "A leaked token. Pick a part and I'll read it."],
  ["product", "Every leak lands in this list."],
  ["checks", "These are the things I sniff out."],
  ["compare", "I never log in. Good dog."],
  ["report", "A sample of what the owner would get."],
  ["developers", "The scanner digs through your folders."],
  ["roadmap", "Where we're walking next."],
  ["faq", "Questions? The short answers are here."],
  ["end", "That's the tour. Select me to go back up."],
];

const FILL: Record<string, string> = { k: "#17120f", f: "#e8590c", d: "#8c340c", w: "#fff4e8", c: "#178a5b" };

function Sprite({ map }: { map: string[] }) {
  return (
    <svg viewBox="0 0 24 18" shapeRendering="crispEdges" className="w-full" aria-hidden="true">
      {map.flatMap((row, y) =>
        [...row].map((c, x) => c !== " " && <rect key={`${x}-${y}`} x={x} y={y} width="1.04" height="1.04" fill={FILL[c]} />),
      )}
    </svg>
  );
}

// Which part of the page is being read.
function stopAt() {
  if (window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 40) return STOPS.length - 1;
  let found = 0;
  STOPS.forEach(([id], i) => {
    const element = document.getElementById(id);
    if (element && element.getBoundingClientRect().top < window.innerHeight * 0.45) found = i;
  });
  return found;
}

export default function Dog({ onHide }: { onHide: () => void }) {
  const [at, setAt] = useState({ stop: 0, progress: 0, left: false });
  const [walking, setWalking] = useState(false);
  const [step, setStep] = useState(0);
  const [talking, setTalking] = useState(true);
  const [near, setNear] = useState(false); // pointer or focus on the dog
  const [hop, setHop] = useState(0);
  const last = useRef(0);

  useEffect(() => {
    let rest: ReturnType<typeof setTimeout>;
    const read = (moved: boolean) => {
      const room = document.documentElement.scrollHeight - window.innerHeight;
      const y = window.scrollY;
      const before = last.current;
      last.current = y;
      setAt((now) => ({
        stop: stopAt(),
        progress: room > 0 ? Math.min(1, y / room) : 0,
        left: y === before ? now.left : y < before,
      }));
      if (!moved || reducedMotion()) return;
      setWalking(true);
      clearTimeout(rest);
      rest = setTimeout(() => setWalking(false), 280);
    };
    const onScroll = () => read(true);
    const onResize = () => read(false);
    read(false);
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onResize);
    return () => {
      clearTimeout(rest);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onResize);
    };
  }, []);

  useEffect(() => {
    if (!walking) return;
    const timer = setInterval(() => setStep((n) => n + 1), 130);
    return () => clearInterval(timer);
  }, [walking]);

  // say something on arriving at a new part, then keep quiet
  useEffect(() => {
    setTalking(true);
    const timer = setTimeout(() => setTalking(false), 3800);
    return () => clearTimeout(timer);
  }, [at.stop]);

  function next() {
    const behavior = reducedMotion() ? "instant" : "smooth";
    setHop((n) => n + 1);
    const target = at.stop >= STOPS.length - 2 ? null : document.getElementById(STOPS[at.stop + 1][0]);
    if (at.stop === STOPS.length - 1) window.scrollTo({ top: 0, behavior });
    else if (target) target.scrollIntoView({ behavior });
    else window.scrollTo({ top: document.documentElement.scrollHeight, behavior });
  }

  const still = reducedMotion();
  const place = still ? 1 : at.progress; // with reduced motion it sits in one corner
  const show = talking || near;
  const pose = walking ? (step % 2 ? STEP_B : STEP_A) : SIT;

  return (
    <div
      className={`dog fixed bottom-2 z-10 w-14 ${at.stop === 0 ? "" : "sm:w-24"}`}
      style={{ left: `calc(12px + (100% - var(--dog) - 24px) * ${place})` }}
      onMouseEnter={() => setNear(true)}
      onMouseLeave={() => setNear(false)}
      onFocus={() => setNear(true)}
      onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setNear(false)}
    >
      {show && (
        // Beside the dog at the top, so it never covers the hero buttons. Above it elsewhere.
        // Clicks go through until you are on the dog.
        <div className={`absolute w-max max-w-[220px] sm:max-w-[280px] ${at.stop === 0 ? "bottom-0 left-full pl-3" : `bottom-full pb-3 ${place > 0.5 ? "right-0" : "left-0"}`} ${near ? "" : "pointer-events-none"}`}>
          <div className="px bg-panel px-3 py-2 font-pixel text-xs leading-5">
            <p>{STOPS[at.stop][1]}</p>
            {near && (
              <button type="button" onClick={onHide} className="mt-1 text-muted underline underline-offset-4 hover:text-ink">
                Hide Sniff
              </button>
            )}
          </div>
        </div>
      )}
      <button type="button" onClick={next} className="block w-full"
        aria-label={at.stop === STOPS.length - 1 ? "Sniff the dog: back to the top" : "Sniff the dog: go to the next part"}>
        <span key={hop} className={`block ${hop ? "dog-hop" : ""}`}>
          <span className="block" style={{ scale: walking && at.left ? "-1 1" : undefined }}>
            <Sprite map={pose} />
          </span>
        </span>
      </button>
    </div>
  );
}
