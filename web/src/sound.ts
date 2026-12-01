/**
 * Procedural WebAudio API sound cue synthesizer (zero external audio files).
 * Activated only on explicit user gestures when sound is enabled.
 */

export type SoundCue = 'blocked' | 'redacted' | 'pending' | 'allowed' | 'killswitch';

let sharedCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctor =
    window.AudioContext ??
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctor) return null;
  if (!sharedCtx) {
    sharedCtx = new Ctor();
  }
  if (sharedCtx.state === 'suspended') {
    void sharedCtx.resume();
  }
  return sharedCtx;
}

function tone(
  ctx: AudioContext,
  freqStart: number,
  freqEnd: number,
  durationSec: number,
  type: OscillatorType,
  gainPeak: number,
  delaySec = 0,
): void {
  const now = ctx.currentTime + delaySec;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();

  osc.type = type;
  osc.frequency.setValueAtTime(freqStart, now);
  osc.frequency.exponentialRampToValueAtTime(Math.max(20, freqEnd), now + durationSec);

  gain.gain.setValueAtTime(0.0001, now);
  gain.gain.linearRampToValueAtTime(gainPeak, now + 0.015);
  gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);

  osc.connect(gain);
  gain.connect(ctx.destination);

  osc.start(now);
  osc.stop(now + durationSec + 0.02);
}

export function playCryptCue(cue: SoundCue, enabled: boolean): void {
  if (!enabled) return;
  try {
    const ctx = getAudioContext();
    if (!ctx) return;

    switch (cue) {
      case 'blocked':
        tone(ctx, 180, 62, 0.22, 'sawtooth', 0.07);
        tone(ctx, 96, 48, 0.26, 'triangle', 0.09, 0.04);
        break;
      case 'redacted':
        tone(ctx, 640, 1280, 0.16, 'sine', 0.055);
        tone(ctx, 960, 420, 0.22, 'triangle', 0.05, 0.07);
        break;
      case 'pending':
        tone(ctx, 440, 440, 0.26, 'sine', 0.055);
        tone(ctx, 554.37, 554.37, 0.34, 'sine', 0.05, 0.11);
        break;
      case 'allowed':
        tone(ctx, 392, 392, 0.18, 'sine', 0.055);
        tone(ctx, 587.33, 587.33, 0.28, 'sine', 0.06, 0.08);
        break;
      case 'killswitch':
        tone(ctx, 240, 210, 0.14, 'square', 0.055);
        tone(ctx, 190, 140, 0.22, 'square', 0.06, 0.14);
        break;
    }
  } catch {
    // Gracefully ignore audio errors in headless/muted environments
  }
}
