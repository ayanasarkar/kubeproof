// The pictures the pixels make. Each is a list of lit cells on a 72 by 44 grid.
// Colours: 0 ink, 1 accent, 2 dark accent, 3 green.
import { SIT } from "./dogFrames";

export const COLS = 72;
export const ROWS = 44;
export type Cell = { x: number; y: number; c: number };
type Pen = CanvasRenderingContext2D;

const INK = "#00f";
const ACCENT = "#f00";
const GREEN = "#0f0";

// Draw with ordinary canvas calls on a tiny canvas, then read back which cells are filled.
function trace(paint: (pen: Pen) => void): Cell[] {
  const canvas = document.createElement("canvas");
  canvas.width = COLS;
  canvas.height = ROWS;
  const pen = canvas.getContext("2d", { willReadFrequently: true });
  if (!pen) return [];
  paint(pen);
  const data = pen.getImageData(0, 0, COLS, ROWS).data;
  const cells: Cell[] = [];
  for (let i = 0; i < COLS * ROWS; i++) {
    const [r, g, b, a] = data.slice(i * 4, i * 4 + 4);
    if (a < 130) continue;
    cells.push({ x: i % COLS, y: Math.floor(i / COLS), c: r > g && r > b ? 1 : g > b ? 3 : 0 });
  }
  return cells;
}

function stroke(pen: Pen, color: string, width: number, path: () => void) {
  pen.strokeStyle = color;
  pen.lineWidth = width;
  pen.beginPath();
  path();
  pen.stroke();
}

const line = (pen: Pen, x1: number, y1: number, x2: number, y2: number) => {
  pen.moveTo(x1, y1);
  pen.lineTo(x2, y2);
};

const key = () =>
  trace((pen) => {
    stroke(pen, INK, 4, () => pen.arc(20, 22, 10, 0, Math.PI * 2));
    stroke(pen, INK, 4, () => line(pen, 30, 22, 62, 22));
    pen.fillStyle = ACCENT;
    pen.fillRect(48, 24, 4, 8);
    pen.fillRect(56, 24, 4, 11);
  });

const lens = () =>
  trace((pen) => {
    stroke(pen, INK, 3.5, () => pen.arc(31, 19, 15, 0, Math.PI * 2));
    stroke(pen, INK, 5.5, () => line(pen, 42, 30, 55, 41));
    pen.fillStyle = ACCENT;
    pen.fillRect(23, 13, 16, 3);
    pen.fillRect(23, 19, 11, 3);
    pen.fillRect(23, 25, 14, 3);
  });

// A boat's steering wheel: kubernetes is the Greek word for helmsman.
const helm = () =>
  trace((pen) => {
    stroke(pen, INK, 3, () => pen.arc(36, 22, 13.5, 0, Math.PI * 2));
    for (let i = 0; i < 8; i++) {
      const angle = (i * Math.PI) / 4;
      const at = (r: number) => [36 + Math.cos(angle) * r, 22 + Math.sin(angle) * r] as const;
      stroke(pen, INK, 2, () => line(pen, ...at(4), ...at(18)));
      pen.fillStyle = INK;
      const [x, y] = at(19.5);
      pen.fillRect(Math.round(x) - 1.5, Math.round(y) - 1.5, 3, 3);
    }
    pen.fillStyle = ACCENT;
    pen.beginPath();
    pen.arc(36, 22, 5, 0, Math.PI * 2);
    pen.fill();
  });

const shield = () =>
  trace((pen) => {
    stroke(pen, INK, 3, () => {
      pen.moveTo(36, 3);
      pen.lineTo(55, 9);
      pen.lineTo(53, 27);
      pen.lineTo(36, 41);
      pen.lineTo(19, 27);
      pen.lineTo(17, 9);
      pen.closePath();
    });
    stroke(pen, GREEN, 4.5, () => {
      pen.moveTo(27, 21);
      pen.lineTo(34, 28);
      pen.lineTo(46, 15);
    });
  });

// Sniff, at double size. The dark outline is left out so the coat reads on black.
function sniff(): Cell[] {
  const color: Record<string, number> = { f: 1, d: 2, w: 0, c: 3 };
  return SIT.flatMap((row, y) =>
    [...row].flatMap((ch, x) =>
      ch in color ? [0, 1, 2, 3].map((n) => ({ x: 12 + x * 2 + (n % 2), y: 4 + y * 2 + (n >> 1), c: color[ch] })) : [],
    ),
  );
}

// Our own letters, so the name lands exactly on the cells.
const LETTERS: Record<string, string[]> = {
  K: ["#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"],
  u: [".....", ".....", "#...#", "#...#", "#...#", "#..##", ".##.#"],
  b: ["#....", "#....", "####.", "#...#", "#...#", "#...#", "####."],
  e: [".....", ".....", ".###.", "#...#", "#####", "#....", ".###."],
  P: ["####.", "#...#", "#...#", "####.", "#....", "#....", "#...."],
  r: [".....", ".....", "#.##.", "##..#", "#....", "#....", "#...."],
  o: [".....", ".....", ".###.", "#...#", "#...#", "#...#", ".###."],
  f: ["..##.", ".#..#", ".#...", "###..", ".#...", ".#...", ".#..."],
};

// One line of the name, centred, at double size.
function word(text: string, top: number, c: number): Cell[] {
  const left = Math.round((COLS - (text.length * 12 - 2)) / 2);
  return [...text].flatMap((letter, n) =>
    LETTERS[letter].flatMap((row, y) =>
      [...row].flatMap((ch, x) =>
        ch === "#" ? [0, 1, 2, 3].map((i) => ({ x: left + n * 12 + x * 2 + (i % 2), y: top + y * 2 + (i >> 1), c })) : [],
      ),
    ),
  );
}

const wordmark = () => [...word("Kube", 6, 0), ...word("Proof", 24, 1)];

export const SCENES = [
  { name: "Leak", caption: "A key leaks.", draw: key },
  { name: "Read", caption: "We read it. We never use it.", draw: lens },
  { name: "Cluster", caption: "We find the cluster it belongs to.", draw: helm },
  { name: "Sniff", caption: "Sniff follows it to the owner.", draw: sniff },
  { name: "Evidence", caption: "You get the evidence.", draw: shield },
  { name: "KubeProof", caption: "Prove it, without logging in.", draw: wordmark },
];
