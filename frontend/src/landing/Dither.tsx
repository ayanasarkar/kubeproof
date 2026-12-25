// The ground of the hero: pixel hills made with ordered dithering, the shading
// trick from old consoles.
import { useEffect, useRef } from "react";
import { reducedMotion } from "./motion";

const CELL = 7; // one square every 7px
const DOT = 3;
const BAYER = [
  [0, 32, 8, 40, 2, 34, 10, 42], [48, 16, 56, 24, 50, 18, 58, 26], [12, 44, 4, 36, 14, 46, 6, 38], [60, 28, 52, 20, 62, 30, 54, 22],
  [3, 35, 11, 43, 1, 33, 9, 41], [51, 19, 59, 27, 49, 17, 57, 25], [15, 47, 7, 39, 13, 45, 5, 37], [63, 31, 55, 23, 61, 29, 53, 21],
];

const clamp = (n: number) => Math.max(0, Math.min(1, n));

// How full a spot is, from 0 (empty) to 1: two rows of hills.
function density(x: number, y: number, w: number, h: number) {
  // measured up from the bottom edge, so the hills stay under the buttons
  const wide = w >= 1024;
  const far = h - (wide ? 125 : 80) + Math.sin(x / 130) * 22 + Math.sin(x / 47) * 8;
  const near = h - (wide ? 66 : 42) + Math.sin(x / 90 + 2) * 16 + Math.sin(x / 31) * 5;
  if (y > near) return 0.62 - clamp((y - near) / 90) * 0.3;
  if (y > far) return 0.34 - clamp((y - far) / 110) * 0.2;
  return 0;
}

export default function Dither() {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    const context = canvas?.getContext("2d");
    const host = canvas?.parentElement;
    if (!canvas || !context || !host) return;

    let w = 0;
    let h = 0;
    let shown = reducedMotion() ? 1 : 0; // the texture develops once, on arrival
    let frame = 0;

    const draw = () => {
      frame = 0;
      context.clearRect(0, 0, w, h);
      context.fillStyle = getComputedStyle(document.documentElement).getPropertyValue("--color-ink");
      context.globalAlpha = 0.24;
      for (let j = 0; j * CELL < h; j++) {
        for (let i = 0; i * CELL < w; i++) {
          const x = i * CELL;
          const y = j * CELL;
          if (density(x, y, w, h) * shown > (BAYER[j % 8][i % 8] + 0.5) / 64) context.fillRect(x, y, DOT, DOT);
        }
      }
    };
    const redraw = () => {
      if (!frame) frame = requestAnimationFrame(draw);
    };
    const resize = () => {
      const ratio = window.devicePixelRatio || 1;
      w = host.clientWidth;
      h = host.clientHeight;
      canvas.width = w * ratio;
      canvas.height = h * ratio;
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      redraw();
    };

    const develop = setInterval(() => {
      if (shown >= 1) return clearInterval(develop);
      shown = Math.min(1, shown + 0.1);
      redraw();
    }, 80);
    const size = new ResizeObserver(resize);
    size.observe(host);
    const theme = new MutationObserver(redraw);
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    resize();

    return () => {
      clearInterval(develop);
      cancelAnimationFrame(frame);
      size.disconnect();
      theme.disconnect();
    };
  }, []);

  return <canvas ref={ref} className="pointer-events-none absolute inset-0 -z-10 size-full" aria-hidden="true" />;
}
