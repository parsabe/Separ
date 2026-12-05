import React from "react";
import { Check, OctagonAlert, Pause } from "lucide-react";
import type { DecisionKind } from "../types";

export const StatusBadge: React.FC<{
  decision: DecisionKind;
  compact?: boolean;
}> = ({ decision, compact = false }) => {
  const normalized = decision.toLowerCase() as DecisionKind;
  if (normalized === "block") {
    return (
      <span
        role="status"
        aria-label="Decision: BLOCK"
        className={`inline-flex items-center gap-1.5 font-mono font-semibold rounded-control border border-block/30 bg-block-soft text-block ${
          compact ? "px-2 py-0.5 text-xs" : "px-2.5 py-1 text-xs"
        }`}
      >
        <OctagonAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>BLOCK</span>
      </span>
    );
  }
  if (normalized === "hold") {
    return (
      <span
        role="status"
        aria-label="Decision: HOLD"
        className={`inline-flex items-center gap-1.5 font-mono font-semibold rounded-control border border-hold/30 bg-hold-soft text-hold ${
          compact ? "px-2 py-0.5 text-xs" : "px-2.5 py-1 text-xs"
        }`}
      >
        <Pause className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>HOLD</span>
      </span>
    );
  }
  return (
    <span
      role="status"
      aria-label="Decision: ALLOW"
      className={`inline-flex items-center gap-1.5 font-mono font-semibold rounded-control border border-allow/30 bg-allow-soft text-allow ${
        compact ? "px-2 py-0.5 text-xs" : "px-2.5 py-1 text-xs"
      }`}
    >
      <Check className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>ALLOW</span>
    </span>
  );
};
