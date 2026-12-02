import React, { useEffect, useRef } from 'react';
import type { GateVerdict } from '@cryptgate/engine';

interface OscilloscopeCanvasProps {
  verdict: GateVerdict;
  killSwitch: boolean;
  redactionCount: number;
  theme: 'paper' | 'ink';
  standby?: boolean;
  traceLabel?: string;
}

const LABELS: Record<GateVerdict, string> = {
  ALLOWED: 'SEAL VERIFIED · ZERO PLAINTEXT',
  BLOCKED: 'INTERCEPTED · GATE CLOSED',
  PENDING_APPROVAL: 'PAUSED · AWAITING OPERATOR CLEARANCE',
  REDACTED: 'SCRUBBED · MULTI-ENCODING BLACKOUT',
};

export function OscilloscopeCanvas({
  verdict,
  killSwitch,
  redactionCount,
  theme,
  standby = false,
  traceLabel = 'CONTAINMENT TRACE · 127.0.0.1 KERNEL',
}: OscilloscopeCanvasProps): React.ReactElement {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let frameId = 0;
    let phase = 0;

    const colors =
      theme === 'ink'
        ? {
            grid: 'rgba(236, 230, 218, 0.08)',
            axis: 'rgba(236, 230, 218, 0.16)',
            ALLOWED: '#49b378',
            BLOCKED: '#e65547',
            PENDING_APPROVAL: '#e0a43a',
            REDACTED: '#ece6da',
          }
        : {
            grid: 'rgba(23, 22, 20, 0.07)',
            axis: 'rgba(23, 22, 20, 0.16)',
            ALLOWED: '#1c6b42',
            BLOCKED: '#c22e22',
            PENDING_APPROVAL: '#9f670a',
            REDACTED: '#171614',
          };

    const render = () => {
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      const width = Math.max(240, Math.floor(rect.width));
      const height = Math.max(40, Math.floor(rect.height));

      if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
        canvas.width = width * dpr;
        canvas.height = height * dpr;
      }

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      // Archival graph paper vertical ticks + center baseline
      ctx.strokeStyle = colors.grid;
      ctx.lineWidth = 1;
      for (let x = 0; x < width; x += 24) {
        ctx.beginPath();
        ctx.moveTo(x + 0.5, 0);
        ctx.lineTo(x + 0.5, height);
        ctx.stroke();
      }
      ctx.strokeStyle = colors.axis;
      ctx.beginPath();
      ctx.moveTo(0, Math.floor(height / 2) + 0.5);
      ctx.lineTo(width, Math.floor(height / 2) + 0.5);
      ctx.stroke();

      const mid = height / 2;
      const stroke = standby
        ? colors.axis
        : killSwitch
          ? colors.BLOCKED
          : colors[verdict];

      // Crisp mechanical pen plotter line (zero neon blur!)
      ctx.beginPath();
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = stroke;

      for (let x = 0; x <= width; x += 1.5) {
        const t = x / width;
        let y = mid;

        if (standby) {
          y = mid + Math.sin(t * 8 + phase * 1.1) * (height * 0.08);
        } else if (killSwitch) {
          y = mid + (Math.sin(x * 1.1 + phase * 10) > 0.94 ? (Math.random() - 0.5) * 6 : 0);
        } else if (verdict === 'BLOCKED') {
          const spike = Math.sin(t * 28 + phase * 4.2) * Math.cos(t * 11 - phase * 1.8);
          y = mid + Math.sign(spike) * Math.pow(Math.abs(spike), 0.6) * (height * 0.4);
        } else if (verdict === 'PENDING_APPROVAL') {
          const beat = (t * 3.5 + phase * 0.35) % 1;
          let pulse = 0;
          if (beat > 0.42 && beat < 0.47) pulse = -1;
          else if (beat >= 0.47 && beat < 0.52) pulse = 0.62;
          else if (beat >= 0.52 && beat < 0.56) pulse = -0.3;
          y = mid + pulse * (height * 0.38);
        } else if (verdict === 'REDACTED') {
          const amp = Math.min(0.4, 0.24 + redactionCount * 0.02);
          y =
            mid +
            (Math.sin(t * 20 + phase * 3.0) * 0.6 + Math.sin(t * 52 - phase * 5.0) * 0.4) *
              (height * amp);
        } else {
          y = mid + Math.sin(t * 10 + phase * 1.8) * (height * 0.24);
        }

        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }

      ctx.stroke();
      ctx.restore();

      phase += 0.025;
      frameId = window.requestAnimationFrame(render);
    };

    frameId = window.requestAnimationFrame(render);
    return () => window.cancelAnimationFrame(frameId);
  }, [verdict, killSwitch, redactionCount, theme, standby]);

  return (
    <div className="seismo-wrap">
      <div className="seismo-meta">
        <span>{traceLabel}</span>
        <span className={`stamp ${standby ? 'ALLOWED' : killSwitch ? 'BLOCKED' : verdict}`}>
          {standby
            ? 'STANDBY · READY TO MINT'
            : killSwitch
              ? 'STOP-ALL ARMED'
              : LABELS[verdict]}
        </span>
      </div>
      <canvas
        ref={canvasRef}
        className="seismo-canvas"
        aria-label="Live containment waveform trace"
      />
    </div>
  );
}
