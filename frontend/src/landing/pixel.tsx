// Our own pixel drawing of a cluster: one control plane, six nodes, one leaked pod.
import type { CSSProperties } from "react";

const COLORS: Record<string, string> = {
  "#": "fill-ink",
  ".": "fill-panel",
  o: "fill-muted",
  x: "fill-accent",
  w: "fill-bg",
};

const NODE = [
  "############",
  "#..........#",
  "#.oo....oo.#",
  "#.oo....oo.#",
  "#..........#",
  "#.oo....oo.#",
  "#.oo....oo.#",
  "#..........#",
  "############",
  "..##....##..",
];
const LEAKED = NODE.map((row, y) => (y === 5 || y === 6 ? row.slice(0, 8) + "xx" + row.slice(10) : row));

const CONTROL = [
  "  ################  ",
  " ################## ",
  "####################",
  "####################",
  "####wwwwwwwwwwww####",
  "####wwwwwwwwwwww####",
  "####################",
  "####################",
  "####xxxxxxxx########",
  "####xxxxxxxx########",
  "####################",
  "####################",
  "####wwwwwwwwwwww####",
  "####wwwwwwwwwwww####",
  "####################",
  "####################",
  " ################## ",
  "  ################  ",
];

function Sprite({ map, x, y }: { map: string[]; x: number; y: number }) {
  return (
    <>
      {map.flatMap((row, j) =>
        [...row].map((c, i) => c !== " " && <rect key={`${i}-${j}`} x={x + i} y={y + j} width="1.04" height="1.04" className={COLORS[c]} />),
      )}
    </>
  );
}

const HUB = { x: 64, y: 45 };
// top-left corner of each node
const NODES = [[58, 3], [102, 20], [102, 60], [58, 76], [14, 60], [14, 20]];
export const LEAK = 2;

const at = (s: number) => ({ animationDelay: `${s}s` }) as CSSProperties;

/** `intro` makes the pieces appear one after another. */
export default function Cluster({ intro = false, className = "" }: { intro?: boolean; className?: string }) {
  return (
    <svg viewBox="0 0 128 90" shapeRendering="crispEdges" className={`cluster w-full ${className}`} aria-hidden="true">
      {NODES.map(([x, y], n) => {
        const dx = x + 6 - HUB.x;
        const dy = y + 5 - HUB.y;
        const steps = Math.floor(Math.hypot(dx, dy) / 3.4);
        return (
          <g key={n}>
            {Array.from({ length: steps }, (_, i) => (
              <rect key={i} x={Math.round(HUB.x + (dx * i) / steps)} y={Math.round(HUB.y + (dy * i) / steps)} width="1.2" height="1.2"
                className="dot fill-muted/60" style={at(0.6 + n * 0.05 + i * 0.03)} />
            ))}
            <rect x={HUB.x - 1} y={HUB.y - 1} width="2" height="2" className="packet fill-accent"
              style={{ "--dx": `${dx}px`, "--dy": `${dy}px`, animationDelay: `${n * 0.3}s` } as CSSProperties} />
          </g>
        );
      })}
      <g className="drop" style={at(0.05)}>
        <Sprite map={CONTROL} x={HUB.x - 10} y={HUB.y - 9} />
      </g>
      {NODES.map(([x, y], n) => (
        <g key={n} className="drop" style={at(0.2 + n * 0.12)}>
          <g className="node">
            <Sprite map={n === LEAK ? LEAKED : NODE} x={x} y={y} />
          </g>
        </g>
      ))}
      {/* corner brackets round the node that leaked */}
      <g className="dot" style={at(1.9)}>
        <g className="blink fill-accent">
          {[[0, 0, 1, 1], [1, 0, -1, 1], [0, 1, 1, -1], [1, 1, -1, -1]].map(([cx, cy, sx, sy]) => {
            const x = NODES[LEAK][0] - 3 + cx * 18;
            const y = NODES[LEAK][1] - 3 + cy * 16;
            return <path key={`${cx}${cy}`} d={`M${x} ${y}h${5 * sx}v${sy}h${-4 * sx}v${4 * sy}h${-sx}z`} />;
          })}
        </g>
      </g>
    </svg>
  );
}
