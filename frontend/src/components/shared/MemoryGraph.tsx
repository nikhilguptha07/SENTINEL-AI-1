import { lazy, Suspense } from "react";
import { AdaptiveCanvas } from "@/components/shared/AdaptiveCanvas";
import { shortId } from "@/lib/utils";
import type { RecalledMemory } from "@/types/api";

const MemoryGraph3D = lazy(() =>
  import("@/animations/memory/MemoryGraph3D").then((m) => ({
    default: m.MemoryGraph3D,
  })),
);

interface MemoryGraphProps {
  memoryEnabled: boolean;
  incidentId: string;
  recalledMemories: RecalledMemory[];
  hasReflection: boolean;
}

function MemoryGraphFallback2D({
  memoryEnabled,
  incidentId,
  recalledMemories,
  hasReflection,
}: MemoryGraphProps) {
  return (
    <svg
      viewBox="0 0 360 210"
      className="h-full w-full"
      role="img"
      aria-label={
        memoryEnabled
          ? `Hindsight Memory Network with ${recalledMemories.length} recalled memories`
          : "Isolated Stateless Incident Node"
      }
    >
      {/* Edges */}
      {memoryEnabled
        ? recalledMemories.map((mem, idx) => {
            const angle = (idx / Math.max(1, recalledMemories.length)) * Math.PI * 1.4 - 0.7;
            const x = 180 + Math.cos(angle) * 115;
            const y = 110 + Math.sin(angle) * 62;
            return (
              <g key={mem.memory_id}>
                <line
                  x1="180"
                  y1="110"
                  x2={x}
                  y2={y}
                  stroke="#818CF8"
                  strokeWidth="2"
                  strokeDasharray="4 3"
                />
                <circle cx={x} cy={y} r="15" fill="#818CF8" fillOpacity="0.22" stroke="#818CF8" strokeWidth="2" />
                <text
                  x={x}
                  y={y + 27}
                  textAnchor="middle"
                  fill="currentColor"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {mem.memory_id}
                </text>
              </g>
            );
          })
        : null}

      {memoryEnabled && hasReflection ? (
        <g>
          <line x1="180" y1="110" x2="180" y2="34" stroke="#B8BEC9" strokeWidth="2" />
          <circle cx="180" cy="34" r="13" fill="#B8BEC9" fillOpacity="0.20" stroke="#B8BEC9" strokeWidth="2" />
          <text
            x="180"
            y="14"
            textAnchor="middle"
            fill="#B8BEC9"
            fontSize="9"
            fontFamily="JetBrains Mono, monospace"
          >
            Hindsight Reflect
          </text>
        </g>
      ) : null}

      {/* Central Current Incident Node */}
      <circle
        cx="180"
        cy="110"
        r="24"
        fill="var(--accent-primary)"
        fillOpacity="0.24"
        stroke="var(--accent-primary)"
        strokeWidth="2.5"
      />
      <text
        x="180"
        y="113"
        textAnchor="middle"
        fill="currentColor"
        fontSize="10"
        fontWeight="bold"
        fontFamily="JetBrains Mono, monospace"
      >
        #{shortId(incidentId, 6)}
      </text>
      <text
        x="180"
        y="196"
        textAnchor="middle"
        fill="var(--text-secondary)"
        fontSize="10"
        fontFamily="Inter, sans-serif"
      >
        {memoryEnabled
          ? recalledMemories.length > 0
            ? `${recalledMemories.length} Memory Node(s) Connected (${recalledMemories.filter((m) => m.verified).length} Verified)`
            : "Memory Enabled · 0 Prior Matches Found"
          : "Isolated Incident · Hindsight Bypassed"}
      </text>
    </svg>
  );
}

/**
 * Interactive Memory Graph Visualization with WebGL 3D network and accessible 2D SVG fallback.
 */
export function MemoryGraph(props: MemoryGraphProps) {
  return (
    <div className="h-[220px] w-full overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-secondary)]">
      <AdaptiveCanvas
        fallback={<MemoryGraphFallback2D {...props} />}
        cameraPosition={[0, 0.2, 4.1]}
        fov={44}
        ariaLabel={
          props.memoryEnabled
            ? "3D Hindsight Memory Discovery Graph"
            : "3D Stateless Isolated Incident Node"
        }
        loadingLabel="Building Hindsight Memory Graph..."
      >
        <Suspense fallback={null}>
          <MemoryGraph3D
            memoryEnabled={props.memoryEnabled}
            recalledMemories={props.recalledMemories}
            hasReflection={props.hasReflection}
          />
        </Suspense>
      </AdaptiveCanvas>
    </div>
  );
}
