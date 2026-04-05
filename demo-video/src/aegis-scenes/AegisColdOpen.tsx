import React from "react";
import {
  AbsoluteFill,
  useCurrentFrame,
  useVideoConfig,
  interpolate,
  spring,
  Sequence,
} from "remotion";
import { BG, TEXT, BORDER, FONT, SHADOW, RADIUS, BADGE } from "../aegis-tokens";

export const AegisColdOpen: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Card entrance
  const cardIn = spring({
    frame,
    fps,
    config: { damping: 200 },
  });

  // Command typing
  const typingStart = Math.floor(0.6 * fps);
  const command = "npm install axios@1.14.1";
  const elapsed = Math.max(0, frame - typingStart);
  const charsToShow = Math.min(Math.floor(elapsed * 0.5), command.length);
  const visibleCmd = command.slice(0, charsToShow);
  const typingDone = charsToShow >= command.length;

  // Cursor blink
  const cursorOn = !typingDone && Math.floor(frame / (fps * 0.4)) % 2 === 0;

  // "added 12 packages" line
  const outputStart = Math.floor(2.2 * fps);

  // Big timer entrance
  const timerStart = Math.floor(2.8 * fps);
  const timerIn = spring({
    frame: frame - timerStart,
    fps,
    config: { damping: 12, stiffness: 200 },
  });

  // Attention badge pulse
  const badgePulse =
    frame > timerStart
      ? interpolate(
          Math.sin((frame - timerStart) * 0.12),
          [-1, 1],
          [0.7, 1]
        )
      : 0;

  return (
    <AbsoluteFill
      style={{
        background: BG.primary,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 48,
        }}
      >
        {/* Terminal card — Aegis elevated style */}
        <div
          style={{
            opacity: cardIn,
            transform: `translateY(${interpolate(cardIn, [0, 1], [16, 0])}px)`,
            width: 840,
            borderRadius: RADIUS.lg,
            border: `1px solid ${BORDER.subtle}`,
            boxShadow: SHADOW.elevation3,
            overflow: "hidden",
          }}
        >
          {/* Window chrome */}
          <div
            style={{
              background: BG.secondary,
              padding: "14px 20px",
              display: "flex",
              alignItems: "center",
              gap: 8,
              borderBottom: `1px solid ${BORDER.subtle}`,
            }}
          >
            <div style={{ width: 12, height: 12, borderRadius: RADIUS.full, background: "#ff5c5c" }} />
            <div style={{ width: 12, height: 12, borderRadius: RADIUS.full, background: "#ffbd14" }} />
            <div style={{ width: 12, height: 12, borderRadius: RADIUS.full, background: "#4ce160" }} />
            <span style={{ marginLeft: 12, fontFamily: FONT.code, fontSize: 13, color: TEXT.secondary }}>
              ~/project
            </span>
          </div>

          {/* Terminal body */}
          <div
            style={{
              background: BG.primary,
              padding: "28px 28px",
              minHeight: 120,
            }}
          >
            <div style={{ display: "flex", fontFamily: FONT.code, fontSize: 20, lineHeight: 1.6 }}>
              <span style={{ color: TEXT.success, marginRight: 10 }}>$</span>
              <span style={{ color: TEXT.primary }}>{visibleCmd}</span>
              {cursorOn && <span style={{ color: TEXT.accent, marginLeft: 2 }}>|</span>}
            </div>

            <Sequence from={outputStart} layout="none" premountFor={fps}>
              <div style={{ marginTop: 14, fontFamily: FONT.code, fontSize: 16, color: TEXT.secondary }}>
                added 12 packages in 1.1s
              </div>
            </Sequence>
          </div>
        </div>

        {/* Timer + caption */}
        <div
          style={{
            opacity: timerIn,
            transform: `scale(${interpolate(timerIn, [0, 1], [0.8, 1])})`,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: 16,
          }}
        >
          {/* Attention badge */}
          <div
            style={{
              opacity: badgePulse,
              background: BADGE.red.bg,
              color: BADGE.red.text,
              fontFamily: FONT.code,
              fontSize: 72,
              fontWeight: "bold",
              padding: "8px 32px",
              borderRadius: RADIUS.lg,
              border: `1px solid ${BORDER.attention}`,
              letterSpacing: -1,
            }}
          >
            1.1s
          </div>

          <div
            style={{
              fontFamily: FONT.body,
              fontSize: 20,
              color: TEXT.secondary,
              textAlign: "center",
              lineHeight: 1.5,
              maxWidth: 500,
            }}
          >
            That's how long it takes for a RAT to execute
            <br />
            during <span style={{ color: TEXT.primary, fontFamily: FONT.code }}>npm install</span>
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};
