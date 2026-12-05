import { useI18n } from "../i18n";
import banner from "../../../Separ.png";
import "./startup.css";

export type StartupStage = "connection" | "preferences" | "dashboard" | "ready";

const progress: Record<StartupStage, number> = {
  connection: 20,
  preferences: 45,
  dashboard: 75,
  ready: 100,
};

export function Startup({ stage }: { stage: StartupStage }) {
  const { t } = useI18n();
  const status = t(`startup.${stage}`);
  const value = progress[stage];
  return (
    <main className="startup">
      <section className="startup-card" aria-label={t("startup.title")}>
        <img src={banner} className="startup-art" alt="Separ" fetchPriority="high" />
        <div className="startup-content">
          <div className="startup-status">
            <h1>{t("startup.title")}</h1>
            <span aria-hidden="true">{value}%</span>
          </div>
          <div
            className="startup-progress"
            role="progressbar"
            aria-label={t("startup.title")}
            aria-valuenow={value}
            aria-valuetext={status}
          >
            <div className="startup-fill" style={{ width: `${value}%` }} />
          </div>
          <p role="status">{status}</p>
        </div>
      </section>
    </main>
  );
}
