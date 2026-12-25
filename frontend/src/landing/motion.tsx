// Small motion helpers. All of them stand still when the reader asks for reduced motion.
import { useEffect, useRef, useState } from "react";

export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** True once the element has been on screen. */
export function useInView<T extends Element>() {
  const ref = useRef<T>(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (!entry.isIntersecting) return;
        setSeen(true);
        observer.disconnect();
      },
      { threshold: 0.4 },
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, seen] as const;
}

const NOISE = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789#$%&*+=<>";

// Letters settle from left to right. The rest is noise, taken from `from` when given.
function mix(text: string, from: string, progress: number) {
  const settled = Math.floor(text.length * progress);
  return [...text]
    .map((c, i) => (i < settled || c === " " ? c : from[Math.floor(Math.random() * from.length)]))
    .join("");
}

/** Text that decodes into place. Screen readers get the real text straight away. */
export function Scramble({ text, from = NOISE, duration = 600 }: { text: string; from?: string; duration?: number }) {
  const [shown, setShown] = useState<string | null>(() => (reducedMotion() ? null : mix(text, from, 0)));

  useEffect(() => {
    if (reducedMotion()) return setShown(null);
    const steps = Math.ceil(duration / 40);
    let step = 0;
    setShown(mix(text, from, 0));
    const timer = setInterval(() => {
      step += 1;
      if (step >= steps) clearInterval(timer);
      setShown(step >= steps ? null : mix(text, from, step / steps));
    }, 40);
    return () => clearInterval(timer);
  }, [text, from, duration]);

  if (shown === null) return <>{text}</>;
  return (
    <>
      <span className="sr-only">{text}</span>
      <span aria-hidden="true">{shown}</span>
    </>
  );
}
