import { useId, useMemo, useRef, useState } from "react";
import type { ChartPoint, HistoryPoint } from "../types";

type SparklineChartProps = {
  series: HistoryPoint[];
  colorVar: string;
  formatValue: (value: number) => string;
  ariaLabel: string;
};

const WIDTH = 680;
const HEIGHT = 176;
const PAD_TOP = 14;
const PAD_BOTTOM = 24;
const PAD_LEFT = 4;
const PAD_RIGHT = 4;

function buildMonotonePath(points: ChartPoint[]): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;

  const slopes = points.slice(0, -1).map((point, index) => {
    const next = points[index + 1];
    return (next.y - point.y) / (next.x - point.x || 1);
  });
  const tangents = points.map((_, index) => {
    if (index === 0) return slopes[0];
    if (index === points.length - 1) return slopes[slopes.length - 1];
    const prev = slopes[index - 1];
    const next = slopes[index];
    return prev * next <= 0 ? 0 : (prev + next) / 2;
  });

  let path = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const cur = points[i];
    const next = points[i + 1];
    const dx = next.x - cur.x;
    const cp1x = cur.x + dx / 3;
    const cp1y = cur.y + (tangents[i] * dx) / 3;
    const cp2x = next.x - dx / 3;
    const cp2y = next.y - (tangents[i + 1] * dx) / 3;
    path += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${next.x.toFixed(1)} ${next.y.toFixed(1)}`;
  }
  return path;
}

export function SparklineChart({ series, colorVar, formatValue, ariaLabel }: SparklineChartProps) {
  const gradientId = useId();
  const containerRef = useRef<HTMLDivElement>(null);
  const [hoverPoint, setHoverPoint] = useState<{ point: ChartPoint; leftPct: number; topPct: number } | null>(null);

  const baseline = HEIGHT - PAD_BOTTOM;
  const usableWidth = WIDTH - PAD_LEFT - PAD_RIGHT;
  const usableHeight = baseline - PAD_TOP;

  const { coords, linePath, areaPath, tickIndices } = useMemo(() => {
    const maxVal = Math.max(...series.map((p) => p.value), 1);
    const pts: ChartPoint[] = series.map((point, index) => {
      const x =
        series.length <= 1
          ? PAD_LEFT + usableWidth
          : PAD_LEFT + (index / (series.length - 1)) * usableWidth;
      const y = baseline - (point.value / maxVal) * usableHeight;
      return { ...point, x, y };
    });
    const line = buildMonotonePath(pts);
    const area =
      pts.length > 0
        ? `${line} L ${pts[pts.length - 1].x.toFixed(1)} ${baseline.toFixed(1)} L ${pts[0].x.toFixed(1)} ${baseline.toFixed(1)} Z`
        : "";
    const ticks =
      pts.length <= 4
        ? pts.map((_, idx) => idx)
        : [0, Math.floor((pts.length - 1) / 3), Math.floor(((pts.length - 1) * 2) / 3), pts.length - 1];
    return { coords: pts, linePath: line, areaPath: area, tickIndices: ticks };
  }, [series, baseline, usableHeight, usableWidth]);

  const handlePointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    if (coords.length === 0 || !containerRef.current) {
      setHoverPoint(null);
      return;
    }
    const rect = event.currentTarget.getBoundingClientRect();
    const relX = Math.max(0, Math.min(1, (event.clientX - rect.left) / Math.max(rect.width, 1)));
    const targetX = relX * WIDTH;
    let best = coords[0];
    let bestDist = Math.abs(best.x - targetX);
    for (const point of coords) {
      const dist = Math.abs(point.x - targetX);
      if (dist < bestDist) {
        best = point;
        bestDist = dist;
      }
    }
    const leftPct = Math.max(10, Math.min(90, (best.x / WIDTH) * 100));
    const topPct = Math.max(22, Math.min(82, (best.y / HEIGHT) * 100));
    setHoverPoint({ point: best, leftPct, topPct });
  };

  return (
    <div ref={containerRef} className="trend-chart-wrap">
      <svg
        className="trend-chart-svg"
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={ariaLabel}
        onPointerMove={handlePointerMove}
        onPointerLeave={() => setHoverPoint(null)}
      >
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={`var(${colorVar})`} stopOpacity="0.28" />
            <stop offset="100%" stopColor={`var(${colorVar})`} stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {[0, 0.5, 1].map((ratio) => {
          const y = PAD_TOP + usableHeight * ratio;
          return (
            <line
              key={ratio}
              x1={PAD_LEFT}
              y1={y}
              x2={WIDTH - PAD_RIGHT}
              y2={y}
              stroke="var(--chart-grid)"
              strokeWidth="1"
              vectorEffect="non-scaling-stroke"
            />
          );
        })}

        {areaPath && <path d={areaPath} fill={`url(#${gradientId})`} />}
        {linePath && (
          <path
            d={linePath}
            fill="none"
            stroke={`var(${colorVar})`}
            strokeWidth="2"
            strokeLinejoin="round"
            strokeLinecap="round"
            vectorEffect="non-scaling-stroke"
          />
        )}

        {hoverPoint && (
          <>
            <line
              x1={hoverPoint.point.x}
              y1={PAD_TOP}
              x2={hoverPoint.point.x}
              y2={baseline}
              stroke="var(--border-strong)"
              strokeDasharray="3 3"
              strokeWidth="1"
              vectorEffect="non-scaling-stroke"
            />
            <circle
              cx={hoverPoint.point.x}
              cy={hoverPoint.point.y}
              r="4"
              fill={`var(${colorVar})`}
              stroke="var(--bg-surface)"
              strokeWidth="2"
              vectorEffect="non-scaling-stroke"
            />
          </>
        )}
      </svg>

      {/* X 轴标签 */}
      <div
        style={{
          position: "absolute",
          left: 0,
          right: 0,
          bottom: 0,
          display: "flex",
          justifyContent: "space-between",
          fontSize: "11px",
          color: "var(--text-muted)",
          fontVariantNumeric: "tabular-nums",
          pointerEvents: "none",
        }}
      >
        {tickIndices.map((idx) => (
          <span key={idx}>{coords[idx]?.label ?? ""}</span>
        ))}
      </div>

      {hoverPoint && (
        <div
          className="trend-chart-tooltip"
          style={{ left: `${hoverPoint.leftPct}%`, top: `${hoverPoint.topPct}%` }}
        >
          <strong>{formatValue(hoverPoint.point.value)}</strong>
          <span>{hoverPoint.point.label}</span>
        </div>
      )}
    </div>
  );
}
