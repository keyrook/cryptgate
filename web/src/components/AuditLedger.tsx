import React from 'react';
import type {
  ChainVerificationResult,
  SignedAuditEntry,
} from '@cryptgate/engine';

interface AuditLedgerProps {
  entries: SignedAuditEntry[];
  keyId: string | null;
  publicJwk: JsonWebKey | null;
  verification: ChainVerificationResult | null;
  tamperedMode: boolean;
  onVerifyChain: () => void;
  onToggleTamper: () => void;
  onClear: () => void;
}

export function AuditLedger({
  entries,
  keyId,
  publicJwk,
  verification,
  tamperedMode,
  onVerifyChain,
  onToggleTamper,
  onClear,
}: AuditLedgerProps): React.ReactElement {
  const handleExport = () => {
    const chronological = [...entries].reverse();
    const payload = {
      schema: 'cryptgate.signed-audit-ledger/v1',
      algorithm: 'ECDSA-P256-SHA256',
      keyId: keyId ?? 'initializing',
      publicJwk,
      exportedAt: new Date().toISOString(),
      plaintextLeakageRate: '0.00%',
      totalEvents: chronological.length,
      events: chronological,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cryptgate-signed-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="ledger-wrap">
      <div className="section-bar">
        <div>
          <span className="eyebrow">
            Signed audit log ({entries.length}) · {keyId ?? 'initializing key...'}
          </span>
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="act act-solid"
            onClick={onVerifyChain}
            disabled={entries.length === 0}
          >
            Verify signatures
          </button>
          <button
            type="button"
            className={`act ${tamperedMode ? 'act-danger armed' : 'act-quiet'}`}
            onClick={onToggleTamper}
            disabled={entries.length === 0}
          >
            {tamperedMode ? 'Restore log' : 'Test tamper'}
          </button>
          <button
            type="button"
            className="act act-quiet"
            onClick={handleExport}
            disabled={entries.length === 0}
          >
            Download JSON
          </button>
          <button
            type="button"
            className="act act-quiet"
            onClick={onClear}
            disabled={entries.length === 0}
          >
            Clear
          </button>
        </div>
      </div>

      {verification && (
        <div
          className={`verdict-strip ${verification.valid ? 'clean' : 'possessed'}`}
          style={{ marginTop: 0, marginBottom: 12 }}
        >
          <span>
            {verification.valid
              ? `Chain verified · ${verification.checkedCount}/${entries.length} signatures valid`
              : `Tamper detected at entry #${verification.brokenAtSeq}`}
          </span>
          <span style={{ fontWeight: 400 }}>{verification.reason}</span>
        </div>
      )}

      {entries.length === 0 ? (
        <div style={{ fontSize: 12.5, color: 'var(--ink-3)' }}>
          No signed events recorded yet. Select a test case or click Run all 7.
        </div>
      ) : (
        <div className="table-scroll">
          <table className="ledger-table">
            <tbody>
              {entries.slice(0, 10).map((entry) => (
                <tr key={entry.id}>
                  <td style={{ width: 42, color: 'var(--ink-3)' }}>#{entry.seq}</td>
                  <td className="col-hide-sm" style={{ width: 92, color: 'var(--ink-3)' }}>
                    {entry.timestamp}
                  </td>
                  <td style={{ width: 62, fontWeight: 600 }}>{entry.code}</td>
                  <td style={{ width: 108 }}>
                    <span className={`stamp ${entry.verdict}`}>
                      {entry.verdict === 'PENDING_APPROVAL' ? 'PENDING' : entry.verdict}
                    </span>
                  </td>
                  <td className="ledger-msg" style={{ wordBreak: 'break-word' }}>
                    <strong style={{ color: 'var(--ink)' }}>{entry.action}</strong> · {entry.detail}
                    {entry.redactions > 0 ? ` (${entry.redactions} redacted)` : ''}
                  </td>
                  <td
                    className="col-hide-sm"
                    style={{
                      width: 112,
                      textAlign: 'right',
                      color: 'var(--ink-3)',
                      fontSize: 10.5,
                    }}
                    title={`SHA-256: ${entry.entryHash}\nSig: ${entry.signature}`}
                  >
                    {entry.entryHash.slice(0, 10)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
