// "A token becomes a cluster": pixels leave the leaked token, pass the three
// checks KubeProof makes, and build the cluster's wheel. Nothing here logs in.
import { useEffect, useRef, useState } from "react";
import { reducedMotion } from "./motion";

const LOOP = 9000;
const GRID = 4;
const COUNT = 900;
const CHECKS = ["Issuer", "Signature", "CA certificate"];
const noise = (n: number) => Math.abs(Math.sin(n * 127.1) * 43758.5453) % 1;
const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);
const clamp = (n: number) => Math.max(0, Math.min(1, n));

/** The cells of a seven-spoked wheel, centred on 0,0. */
function wheel(radius: number) {
  const cells: [number, number][] = [];
  const corner = Array.from({ length: 7 }, (_, i) => {
    const a = -Math.PI / 2 + (i * Math.PI * 2) / 7;
    return [Math.cos(a) * radius, Math.sin(a) * radius];
  });
  const line = (x1: number, y1: number, x2: number, y2: number, thick: number) => {
    const steps = Math.ceil(Math.hypot(x2 - x1, y2 - y1) / GRID);
    for (let s = 0; s <= steps; s++)
      for (let t = 0; t < thick; t++) {
        const x = x1 + ((x2 - x1) * s) / steps;
        const y = y1 + ((y2 - y1) * s) / steps;
        const k = 1 - (t * GRID) / Math.max(1, Math.hypot(x, y));
        cells.push([x * k, y * k]);
      }
  };
  corner.forEach(([x, y], i) => {
    const [nx, ny] = corner[(i + 1) % 7];
    line(x, y, nx, ny, 3);
    line(x * 0.2, y * 0.2, x * 0.78, y * 0.78, 2);
  });
  for (let a = 0; a < 40; a++) cells.push([Math.cos(a / 6.37) * radius * 0.22, Math.sin(a / 6.37) * radius * 0.22]);
  return cells;
}

export default function Trace() {
  const ref = useRef<HTMLCanvasElement>(null);
  const [passed, setPassed] = useState(0); // checks passed; 4 means the cluster is built

  useEffect(() => {
    const canvas = ref.current;
    const pen = canvas?.getContext("2d");
    if (!canvas || !pen) return;
    let w = 0, h = 0, frame = 0, start = 0, seen = false, last = -1;
    let cells: [number, number][] = [];

    const draw = (time: number) => {
      const t = reducedMotion() ? 0.8 : ((time - start) % LOOP) / LOOP;
      const style = getComputedStyle(document.documentElement);
      const accent = style.getPropertyValue("--color-accent");
      const wide = w >= 800;
      // along = the way the pixels travel, across = the other way
      const length = wide ? w : h;
      const breadth = wide ? h : w;
      const point = (along: number, across: number): [number, number] => (wide ? [along, across] : [across, along]);
      const mid = breadth / 2;
      const gates = [0.3, 0.45, 0.6].map((f) => f * length);
      const [cx, cy] = point(length * 0.82, mid);
      pen.clearRect(0, 0, w, h);

      // the three checks, as open gates
      gates.forEach((g, i) => {
        const lit = t > 0.25 + i * 0.1;
        pen.fillStyle = lit ? accent : "#3f3f46";
        for (let y = -88; y <= 88; y += 8) {
          if (Math.abs(y) < 36) continue;
          const [x1, y1] = point(g, mid + y);
          pen.fillRect(x1 - 3, y1 - 3, 6, 6);
        }
      });

      let arrived = 0;
      for (let i = 0; i < COUNT; i++) {
        const [tx, ty] = cells[i % cells.length];
        const p = clamp((t - 0.08 - noise(i) * 0.3) / 0.36);
        // home is a three-part token block
        const col = i % 45, row = Math.floor(i / 45);
        const part = col < 12 ? 0 : col < 31 ? 1 : 2;
        const size = wide ? 5 : 4;
        const home: [number, number] = wide
          ? [length * 0.04 + col * Math.min(4.4, length * 0.0045) + part * 8, mid - 50 + row * 5]
          : [24 + col * ((w - 64) / 45) + part * 8, 24 + row * 5];
        const through = point(length * 0.45, mid + (noise(i + 7) - 0.5) * 56);
        const end = [cx + tx, cy + ty];
        const e = ease(p);
        let x = (1 - e) ** 2 * home[0] + 2 * (1 - e) * e * through[0] + e * e * end[0];
        let y = (1 - e) ** 2 * home[1] + 2 * (1 - e) * e * through[1] + e * e * end[1];
        const fade = clamp((t - 0.92) / 0.08); // fall apart, ready for the next run
        x += (noise(i + 2) - 0.5) * 220 * fade;
        y += (noise(i + 4) - 0.5) * 220 * fade;
        if (p === 1) arrived++;
        pen.globalAlpha = 1 - fade;
        pen.fillStyle = p === 1 ? accent : p > 0 ? (noise(i + 9) > 0.7 ? accent : "#f4f4f5") : ["#71717a", "#f4f4f5", accent][part];
        pen.fillRect(Math.round(x / GRID) * GRID, Math.round(y / GRID) * GRID, p === 0 || p === 1 ? size - 1 : 3, p === 0 || p === 1 ? size - 1 : 3);
      }
      pen.globalAlpha = 1;

      // brackets close in on the finished cluster
      const done = arrived > COUNT * 0.97 && t < 0.92;
      if (done) {
        const r = (wide ? 118 : 100) + Math.max(0, 0.82 - t) * 300;
        pen.fillStyle = "#3ccf91";
        for (const sx of [-1, 1]) for (const sy of [-1, 1]) {
          pen.fillRect(cx + sx * r - (sx > 0 ? 28 : 0), cy + sy * r - (sy > 0 ? 6 : 0), 28, 6);
          pen.fillRect(cx + sx * r - (sx > 0 ? 6 : 0), cy + sy * r - (sy > 0 ? 28 : 0), 6, 28);
        }
      }
      const now = done ? 4 : [0.25, 0.35, 0.45].filter((at) => t > at && t < 0.92).length;
      if (now !== last) setPassed((last = now));
    };
    const loop = (time: number) => {
      draw(time);
      frame = seen && !reducedMotion() ? requestAnimationFrame(loop) : 0;
    };
    const resize = () => {
      const ratio = window.devicePixelRatio || 1;
      w = canvas.clientWidth;
      h = canvas.clientHeight;
      canvas.width = w * ratio;
      canvas.height = h * ratio;
      pen.setTransform(ratio, 0, 0, ratio, 0, 0);
      cells = wheel(w >= 800 ? 92 : 78);
      if (!frame) frame = requestAnimationFrame(loop);
    };
    const size = new ResizeObserver(resize);
    size.observe(canvas);
    const watch = new IntersectionObserver(([entry]) => {
      // each time it scrolls into view, the story starts from the token
      if (entry.isIntersecting && !seen) start = performance.now();
      seen = entry.isIntersecting;
      if (seen && !frame) frame = requestAnimationFrame(loop);
    }, { threshold: 0.3 });
    watch.observe(canvas);
    return () => {
      cancelAnimationFrame(frame);
      size.disconnect();
      watch.disconnect();
    };
  }, []);

  return (
    <section className="border-b-2 border-ink bg-code text-code-ink" aria-label="How a leaked token is traced to a cluster">
      <div className="mx-auto w-full max-w-[1240px] px-5 py-14 sm:px-8 lg:py-20">
        <h2 className="max-w-4xl text-balance font-pixel text-[28px] leading-[1.15] lg:text-[44px]">One leaked token. Which cluster?</h2>
        <canvas ref={ref} className="mt-8 h-[640px] w-full min-[864px]:h-[300px]" aria-hidden="true" />
        <ol className="mt-6 grid grid-cols-2 gap-3 font-pixel text-sm md:grid-cols-4">
          {[...CHECKS, "Likely owner: staging-1 (sample)"].map((name, i) => (
            <li key={name} className={`border-t-[3px] pt-3 ${passed > i ? (i === 3 ? "border-ok text-ok" : "border-accent") : "border-[#27272d] text-[#71717a]"}`}>{name}</li>
          ))}
        </ol>
      </div>
    </section>
  );
}
