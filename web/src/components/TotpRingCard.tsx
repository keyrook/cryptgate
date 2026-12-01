import React, { useEffect, useState } from 'react';
import { generateTotpCode, type EphemeralTotpResult } from '@cryptgate/engine';

interface TotpRingCardProps {
  base32Seed: string;
  itemRef: string;
  onCodeChange?: (code: string) => void;
}

export function TotpRingCard({
  base32Seed,
  itemRef,
  onCodeChange,
}: TotpRingCardProps): React.ReactElement {
  const [totp, setTotp] = useState<EphemeralTotpResult | null>(null);

  useEffect(() => {
    let active = true;

    const refresh = async () => {
      try {
        const res = await generateTotpCode(base32Seed, Date.now(), 30, 6);
        if (active) {
          setTotp(res);
          onCodeChange?.(res.code);
        }
      } catch {
        // Ignore if WebCrypto unavailable
      }
    };

    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, 1000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [base32Seed, onCodeChange]);

  const remaining = totp?.remainingSeconds ?? 30;
  const progress = remaining / 30;
  const radius = 21;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - progress);
  const formattedCode = totp ? `${totp.code.slice(0, 3)} ${totp.code.slice(3)}` : '--- ---';

  return (
    <div className="totp-instrument">
      <svg width="52" height="52" viewBox="0 0 52 52" aria-label={`Expires in ${remaining}s`}>
        <circle
          cx="26"
          cy="26"
          r={radius}
          fill="none"
          stroke="var(--rule)"
          strokeWidth="2.5"
        />
        <circle
          cx="26"
          cy="26"
          r={radius}
          fill="none"
          stroke={remaining <= 6 ? 'var(--vermilion)' : 'var(--forest)'}
          strokeWidth="2.5"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 26 26)"
          style={{ transition: 'stroke-dashoffset 0.35s linear' }}
        />
        <text
          x="26"
          y="30"
          textAnchor="middle"
          fill="var(--ink)"
          fontFamily="IBM Plex Mono, monospace"
          fontSize="11"
          fontWeight="600"
        >
          {remaining}s
        </text>
      </svg>

      <div>
        <div className="eyebrow" style={{ color: 'var(--forest)' }}>
          RFC 6238 Ephemeral 2FA · {itemRef}
        </div>
        <div className="totp-digits">{formattedCode}</div>
        <div className="totp-caption">
          Derived locally via WebCrypto HMAC-SHA1. Agent receives only the 30s code; Base32 seed remains sealed.
        </div>
      </div>
    </div>
  );
}
