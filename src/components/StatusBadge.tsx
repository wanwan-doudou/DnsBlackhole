import type { ReactNode } from "react";

export type BadgeTone = "neutral" | "success" | "warning" | "danger" | "info";

type StatusBadgeProps = {
  tone?: BadgeTone;
  children: ReactNode;
  title?: string;
};

export function StatusBadge({ tone = "neutral", children, title }: StatusBadgeProps) {
  return (
    <span className={`status-badge ${tone}`} title={title}>
      {children}
    </span>
  );
}
