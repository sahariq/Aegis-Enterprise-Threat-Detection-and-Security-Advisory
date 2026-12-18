import { useMemo } from "react";

export interface ContourPoint {
  packetsPerSecond: number;
  attacks: number;
}

interface ContourProps {
  points: ContourPoint[];
  height: number;
  label: string;
}

const WIDTH = 1000;
const SLOTS = 60;
const REACH = 5;
const FLOWS = [
  { depth: 1, fill: "var(--depth-1)" },
  { depth: 0.7, fill: "var(--depth-2)" },
  { depth: 0.4, fill: "var(--depth-3)" },
];
const ATTACKS = [
  { depth: 1, fill: "var(--danger-tint)" },
  { depth: 0.5, fill: "var(--danger-fill)" },
];

function smooth(values: number[]): number[] {
  return values.map((_, index) => {
    let sum = 0;
    let weight = 0;
    for (let offset = -REACH; offset <= REACH; offset += 1) {
      const value = values[index + offset];
      if (value === undefined) continue;
      const share = REACH + 1 - Math.abs(offset);
      sum += value * share;
      weight += share;
    }
    return sum / weight;
  });
}

function area(values: number[], scale: number, height: number): string {
  const step = WIDTH / (SLOTS - 1);
  const points = values.map((value, index) => [index * step, height - value * scale]);
  let path = `M0 ${height}L${points[0].join(" ")}`;
  for (let index = 1; index < points.length; index += 1) {
    const [x0, y0] = points[index - 1];
    const [x1, y1] = points[index];
    const middle = (x0 + x1) / 2;
    path += `C${middle} ${y0} ${middle} ${y1} ${x1} ${y1}`;
  }
  return `${path}L${WIDTH} ${height}Z`;
}

/** Traffic volume drawn as depth contours. Attacks surface through it in red. */
export function Contour({ points, height, label }: ContourProps) {
  const layers = useMemo(() => {
    const padding = Array.from({ length: Math.max(0, SLOTS - points.length) }, () => 0);
    const recent = points.slice(-SLOTS);
    const flows = smooth([...padding, ...recent.map((point) => point.packetsPerSecond)]);
    const attacks = smooth([...padding, ...recent.map((point) => point.attacks)]);
    const scale = (height * 0.94) / Math.max(1, ...flows);
    return [
      ...FLOWS.map(({ depth, fill }) => ({ fill, path: area(flows, scale * depth, height) })),
      ...ATTACKS.map(({ depth, fill }) => ({ fill, path: area(attacks, scale * depth, height) })),
    ];
  }, [points, height]);

  return (
    <svg className="contour" viewBox={`0 0 ${WIDTH} ${height}`} height={height} preserveAspectRatio="none" role="img" aria-label={label}>
      {layers.map(({ fill, path }) => (
        <path key={fill} d={path} fill={fill} />
      ))}
    </svg>
  );
}
