import { useEffect, useRef, useState, type CSSProperties } from "react";
import { useI18n } from "../i18n";
import splash from "../assets/separ-splash.jpg";
import "./startup.css";

export type StartupStage = "connection" | "preferences" | "dashboard" | "ready";

const progress: Record<StartupStage, number> = {
  connection: 20,
  preferences: 45,
  dashboard: 75,
  ready: 100,
};

// index.html shows the same screen at this value before the script has loaded
const BOOT_VALUE = 6;
// deterministic spread of the sparks: position, size, duration, delay and drift per spark
const EMBERS = Array.from({ length: 14 }, (_, i) => ({
  "--x": `${4 + i * 6.8}%`,
  "--size": `${2 + ((i * 7) % 3)}px`,
  "--duration": `${5 + ((i * 5) % 7) * 0.6}s`,
  "--delay": `${-i * 0.83}s`,
  "--drift": `${(((i * 13) % 9) - 4) * 12}px`,
}));

/** The shown percentage eases toward the stage's value instead of jumping. */
function useEasedValue(target: number): number {
  const [shown, setShown] = useState(BOOT_VALUE);
  const current = useRef(BOOT_VALUE);
  useEffect(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
      current.current = target;
      setShown(target);
      return;
    }
    let frame = 0;
    const step = () => {
      const delta = target - current.current;
      current.current = Math.abs(delta) < 0.5 ? target : current.current + delta * 0.12;
      setShown(current.current);
      if (current.current !== target) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [target]);
  return Math.round(shown);
}

export function Startup({ stage, leaving = false }: { stage: StartupStage; leaving?: boolean }) {
  const { t } = useI18n();
  const status = t(`startup.${stage}`);
  const value = progress[stage];
  const shown = useEasedValue(value);
  return (
    <main className={leaving ? "startup startup-leaving" : "startup"}>
      <div className="startup-embers" aria-hidden="true">
        {EMBERS.map((ember, i) => <i key={i} style={ember as CSSProperties} />)}
      </div>
      <section className="startup-stage" aria-label={t("startup.title")}>
        <div className="startup-art-frame">
          <img src={splash} className="startup-art" alt="Separ" fetchPriority="high" />
          <span className="startup-shine" aria-hidden="true" />
        </div>
        <div className="startup-content">
          <div className="startup-status">
            <h1>{t("startup.title")}</h1>
            <span aria-hidden="true">{shown}%</span>
          </div>
          <div
            className="startup-progress"
            role="progressbar"
            aria-label={t("startup.title")}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={value}
            aria-valuetext={status}
          >
            <div className="startup-fill" style={{ width: `${shown}%` }} />
          </div>
          <p role="status">{status}</p>
        </div>
      </section>
    </main>
  );
}
