import React from "react";
import { Activity, Network, Wifi, WifiOff } from "lucide-react";

type LivePulseHeaderProps = {
  captureInterface: string;
  connected: boolean;
  streamProcessing: boolean;
  sessionPacketsAnalyzed: number;
};

function LivePulseHeaderComponent({
  captureInterface,
  connected,
  streamProcessing,
  sessionPacketsAnalyzed,
}: LivePulseHeaderProps) {
  return (
    <header className="ids-pulse-header aegis-card">
      <div className="ids-pulse-title-wrap">
        <h1 className="aegis-dash-title">Real-time IDS</h1>
        <p className="aegis-dash-subtitle">Dedicated live pulse, anomaly visualization, and explainable response.</p>
      </div>

      <div className="ids-pulse-right">
        <div className="ids-model-badge-wrap">
          <div className="ids-model-led-badge">
            <span className={`ids-model-led ${streamProcessing ? "ids-model-led--active" : ""}`} />
            <span className="ids-model-name">CNN-LSTM · Deep Learning</span>
          </div>
          <div className="ids-model-led-badge">
            <span className={`ids-model-led ${streamProcessing ? "ids-model-led--active" : ""}`} />
            <span className="ids-model-name">XGBoost · Flow Analysis</span>
          </div>
        </div>

        <div className="ids-capture-panel">
          <div className="ids-capture-item">
            <Network size={14} />
            <span>Interface: {captureInterface}</span>
          </div>
          <div className="ids-capture-item">
            {connected ? <Wifi size={14} /> : <WifiOff size={14} />}
            <span>{connected ? "Capture Active" : "Capture Disconnected"}</span>
          </div>
          <div className="ids-capture-item ids-capture-item--count">
            <Activity size={14} />
            <span>Packets analyzed: {sessionPacketsAnalyzed.toLocaleString()}</span>
          </div>
        </div>
      </div>
    </header>
  );
}

export const LivePulseHeader = React.memo(LivePulseHeaderComponent);
