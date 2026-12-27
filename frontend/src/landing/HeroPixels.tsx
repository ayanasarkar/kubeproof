// The hero background: loose pixels drift across the whole hero and gather, one
// picture after another, in the empty box this component leaves beside the headline.
import { useEffect, useRef, useState } from "react";
import { reducedMotion } from "./motion";
import { COLS, ROWS, SCENES, type Cell } from "./shapes";

const MOVE_MS = 900;
const HOLD_MS = 2200;
const COUNT = 1100; // more than the biggest picture needs; the spare ones are the background
const FAINT = 0.13; // how strong a background square is

type Dot = {
  x: number; y: number; // where it is now, in canvas pixels
  fromX: number; fromY: number;
  alpha: number; fromAlpha: number; // faint in the background, solid in a picture
  cell: Cell | null; // its place in the picture, or null for a background square
  fx: number; fy: number; // its place in the background, as a fraction of the hero
  c: number;
  fromC: number;
  delay: number;
};

const ease = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2);
// A repeatable scatter, so the background always settles the same way.
const noise = (n: number) => Math.abs(Math.sin(n * 91.7) * 43758.5) % 1;

export default function HeroPixels() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const [scene, setScene] = useState(0);
  const [playing, setPlaying] = useState(() => !reducedMotion());
  const [seen, setSeen] = useState(false);
  const show = useRef<(index: number) => void>(() => {});

  useEffect(() => {
    const canvas = canvasRef.current;
    const box = boxRef.current;
    const host = canvas?.offsetParent as HTMLElement | null; // the whole hero
    const pen = canvas?.getContext("2d");
    if (!canvas || !box || !host || !pen) return;

    let w = 0;
    let h = 0;
    let started = 0;
    let frame = 0;
    let visible = false;
    let pointer: { x: number; y: number } | null = null;
    let burst: { x: number; y: number; at: number } | null = null; // a click scatters the pixels
    const pictures = SCENES.map((s) => s.draw());
    const dots: Dot[] = Array.from({ length: COUNT }, (_, i) => ({
      x: -20, y: -20, fromX: -20, fromY: -20, alpha: FAINT, fromAlpha: FAINT, cell: null, fx: noise(i), fy: noise(i + 0.5), c: 0, fromC: 0, delay: 0,
    }));

    const draw = (time: number) => {
      const style = getComputedStyle(document.documentElement);
      const read = (name: string) => style.getPropertyValue(name);
      const colors = [read("--color-ink"), read("--color-accent"), "#a8430c", read("--color-ok")];
      // the box can move when fonts load or the window changes, so measure it each time
      const around = canvas.getBoundingClientRect();
      const at = box.getBoundingClientRect();
      const cell = Math.max(4, Math.floor(Math.min(at.width / 60, at.height / ROWS)));
      const left = at.left - around.left + (at.width - COLS * cell) / 2;
      const top = at.top - around.top + (at.height - ROWS * cell) / 2;
      const size = cell - Math.max(1, Math.round(cell * 0.18));

      pen.clearRect(0, 0, w, h);
      const near: [number, number][] = []; // loose pixels close to the pointer
      dots.forEach((dot, i) => {
        const t = reducedMotion() ? 1 : Math.max(0, Math.min(1, (time - started - dot.delay) / MOVE_MS));
        const toX = dot.cell ? left + dot.cell.x * cell : dot.fx * w;
        const toY = dot.cell ? top + dot.cell.y * cell : dot.fy * h;
        dot.x = dot.fromX + (toX - dot.fromX) * ease(t);
        dot.y = dot.fromY + (toY - dot.fromY) * ease(t);
        // snap to whole cells, so it stays pixel art even while flying
        let x = left + Math.round((dot.x - left) / cell) * cell;
        let y = top + Math.round((dot.y - top) / cell) * cell;
        if (pointer) {
          const dx = x - pointer.x;
          const dy = y - pointer.y;
          const gap = Math.hypot(dx, dy) || 1;
          if (gap < 100) {
            x += Math.round(((dx / gap) * (100 - gap)) / 2 / cell) * cell;
            y += Math.round(((dy / gap) * (100 - gap)) / 2 / cell) * cell;
          }
        }
        if (burst) {
          const age = (time - burst.at) / 700;
          const dx = x - burst.x;
          const dy = y - burst.y;
          const gap = Math.hypot(dx, dy) || 1;
          const wave = age < 1 ? Math.max(0, 1 - Math.abs(gap - age * 520) / 60) : 0;
          x += Math.round(((dx / gap) * wave * 40) / cell) * cell;
          y += Math.round(((dy / gap) * wave * 40) / cell) * cell;
        }
        if (pointer && !dot.cell && Math.hypot(x - pointer.x, y - pointer.y) < 150 && near.length < 28) near.push([x, y]);
        // squares only turn solid on their way into a picture, so the background never flashes
        dot.alpha = dot.fromAlpha + ((dot.cell ? 1 : FAINT) - dot.fromAlpha) * ease(t);
        const loose = !dot.cell && t === 1;
        const twinkle = loose && !reducedMotion() && noise(i + Math.floor(time / 220)) > 0.985;
        const side = dot.alpha < 0.5 ? Math.min(size, 4) : size;
        pen.globalAlpha = twinkle ? 0.45 : dot.alpha;
        pen.fillStyle = colors[t < 0.5 ? dot.fromC : dot.c]; // recolour halfway there
        pen.fillRect(x, y, side, side);
      });

      // near the pointer the loose pixels wire up into a little network, like nodes in a cluster
      const wire = (x1: number, y1: number, x2: number, y2: number) => {
        const steps = Math.floor(Math.hypot(x2 - x1, y2 - y1) / 7);
        for (let s = 1; s < steps; s++) pen.fillRect(Math.round(x1 + ((x2 - x1) * s) / steps), Math.round(y1 + ((y2 - y1) * s) / steps), 2, 2);
      };
      pen.fillStyle = colors[1];
      near.forEach(([x, y], i) => {
        pen.globalAlpha = 0.55;
        pen.fillRect(x - 1, y - 1, 6, 6);
        pen.globalAlpha = 0.24;
        near.slice(i + 1).forEach(([ox, oy]) => Math.hypot(ox - x, oy - y) < 85 && wire(x, y, ox, oy));
      });
      pen.globalAlpha = 1;
    };

    const loop = (time: number) => {
      draw(time);
      frame = visible && !reducedMotion() ? requestAnimationFrame(loop) : 0;
    };
    const redraw = () => {
      if (!frame) frame = requestAnimationFrame(loop);
    };

    show.current = (index) => {
      const picture = pictures[index];
      started = performance.now();
      dots.forEach((dot, i) => {
        const target = picture[i] ?? null;
        dot.fromX = dot.x;
        dot.fromY = dot.y;
        dot.fromAlpha = dot.alpha;
        dot.cell = target;
        dot.fromC = dot.c;
        dot.c = target?.c ?? 0;
        // a sweep from left to right, roughened a little
        dot.delay = ((target?.x ?? 0) / COLS) * 350 + noise(i + 3) * 150;
      });
      redraw();
    };

    const resize = () => {
      const ratio = window.devicePixelRatio || 1;
      w = host.clientWidth;
      h = host.clientHeight;
      canvas.width = w * ratio;
      canvas.height = h * ratio;
      pen.setTransform(ratio, 0, 0, ratio, 0, 0);
      redraw();
    };
    const move = (event: PointerEvent) => {
      if (event.pointerType === "touch") return;
      const around = canvas.getBoundingClientRect();
      pointer = { x: event.clientX - around.left, y: event.clientY - around.top };
      redraw();
    };
    const press = (event: PointerEvent) => {
      const around = canvas.getBoundingClientRect();
      burst = { x: event.clientX - around.left, y: event.clientY - around.top, at: performance.now() };
      redraw();
    };
    const leave = () => {
      pointer = null;
      redraw();
    };

    const size = new ResizeObserver(resize);
    size.observe(host);
    const watch = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      setSeen(visible);
      if (visible) redraw();
    }, { threshold: 0.2 });
    watch.observe(box);
    const theme = new MutationObserver(redraw);
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    host.addEventListener("pointermove", move);
    host.addEventListener("pointerleave", leave);
    host.addEventListener("pointerdown", press);
    resize();
    // start as background, so the first picture assembles on screen
    dots.forEach((dot) => {
      dot.x = dot.fromX = dot.fx * w;
      dot.y = dot.fromY = dot.fy * h;
    });

    return () => {
      cancelAnimationFrame(frame);
      size.disconnect();
      watch.disconnect();
      theme.disconnect();
      host.removeEventListener("pointermove", move);
      host.removeEventListener("pointerleave", leave);
      host.removeEventListener("pointerdown", press);
    };
  }, []);

  useEffect(() => show.current(scene), [scene]);

  useEffect(() => {
    if (!playing || !seen) return;
    const timer = setTimeout(() => setScene((scene + 1) % SCENES.length), MOVE_MS + HOLD_MS);
    return () => clearTimeout(timer);
  }, [scene, playing, seen]);

  return (
    <div className="min-w-0">
      <canvas ref={canvasRef} className="pointer-events-none absolute inset-0 -z-10 size-full" aria-hidden="true" />
      <div ref={boxRef} className="h-[260px] sm:h-[360px] lg:h-[420px]" aria-hidden="true" />
      <div className="relative">
        <p className="min-h-7 text-center font-pixel text-base sm:text-[22px]" aria-live="polite">{SCENES[scene].caption}</p>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 font-pixel text-xs">
          {SCENES.map((s, i) => (
            <button key={s.name} type="button" aria-pressed={scene === i} onClick={() => { setPlaying(false); setScene(i); }}
              className={`border-b-[3px] bg-bg px-1 py-1 ${scene === i ? "border-accent" : "border-transparent text-muted hover:text-ink"}`}>
              {s.name}
            </button>
          ))}
          <button type="button" onClick={() => setPlaying(!playing)} className="border border-line bg-bg px-3 py-1 text-muted hover:border-ink hover:text-ink">
            {playing ? "Pause" : "Play"}
          </button>
        </div>
      </div>
    </div>
  );
}
