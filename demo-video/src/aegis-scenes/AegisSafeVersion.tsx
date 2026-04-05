import React from "react";
import {
  AbsoluteFill,
  useCurrentFrame,
  useVideoConfig,
  interpolate,
  spring,
  Sequence,
} from "remotion";
import { BG, TEXT, BORDER, FONT, SHADOW, RADIUS, BADGE, PRIM } from "../aegis-tokens";

export const AegisSafeVersion: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Suggestion card entrance
  const suggestIn = spring({
    frame,
    fps,
    config: { damping: 200 },
  });

  // Terminal card
  const termIn = spring({
    frame: frame - Math.floor(0.3 * fps),
    fps,
    config: { damping: 200 },
  });

  // Typing
  const typingStart = Math.floor(0.8 * fps);
  const command = "npm install axios@1.7.9";
  const elapsed = Math.max(0, frame - typingStart);
  const charsToShow = Math.min(Math.floor(elapsed * 0.7), command.length);
  const visibleCmd = command.slice(0, charsToShow);

  // Check marks cascade
  const check1 = spring({ frame: frame - Math.floor(2.2 * fps), fps, config: { damping: 200 } });
  const check2 = spring({ frame: frame - Math.floor(2.5 * fps), fps, config: { damping: 200 } });
  const check3 = spring({ frame: frame - Math.floor(2.8 * fps), fps, config: { damping: 200 } });

  // SAFE badge
  const safeIn = spring({
    frame: frame - Math.floor(3.2 * fps),
    fps,
    config: { damping: 12, stiffness: 180 },
  });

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
          gap: 28,
        }}
      >
        {/* Suggestion pill */}
        <div
          style={{
            opacity: suggestIn,
            transform: `translateY(${interpolate(suggestIn, [0, 1], [8, 0])}px)`,
            padding: "16px 32px",
            background: BADGE.green.bg,
            border: `1px solid ${BORDER.success}`,
            borderRadius: RADIUS.lg,
            textAlign: "center",
          }}
        >
          <div style={{ fontFamily: FONT.body, fontSize: 14, color: TEXT.secondary }}>
            DepGuard suggests a safe version
          </div>
          <div
            style={{
              fontFamily: FONT.code,
              fontSize: 28,
              fontWeight: "bold",
              color: BADGE.green.text,
              marginTop: 6,
            }}
          >
            axios@1.7.9
          </div>
        </div>

        {/* Terminal card */}
        <div
          style={{
            opacity: termIn,
            transform: `translateY(${interpolate(termIn, [0, 1], [12, 0])}px)`,
            width: 840,
            borderRadius: RADIUS.lg,
            border: `1px solid ${BORDER.subtle}`,
            boxShadow: SHADOW.elevation3,
            overflow: "hidden",
          }}
        >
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
          <div style={{ background: BG.primary, padding: "24px 28px" }}>
            <div style={{ display: "flex", fontFamily: FONT.code, fontSize: 20, lineHeight: 1.6 }}>
              <span style={{ color: TEXT.success, marginRight: 10 }}>$</span>
              <span style={{ color: TEXT.primary }}>{visibleCmd}</span>
            </div>

            {/* Check results */}
            {[
              { text: "Reputation: 92/100 — clean", opacity: check1 },
              { text: "Sandbox: 0 signals — clean", opacity: check2 },
              { text: "Install allowed", opacity: check3 },
            ].map(({ text, opacity }, i) => (
              <div
                key={i}
                style={{
                  opacity,
                  transform: `translateX(${interpolate(opacity, [0, 1], [8, 0])}px)`,
                  marginTop: i === 0 ? 14 : 4,
                  fontFamily: FONT.code,
                  fontSize: 16,
                  color: TEXT.success,
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                }}
              >
                <span>✓</span>
                <span>{text}</span>
              </div>
            ))}
          </div>
        </div>

        {/* SAFE badge */}
        <div
          style={{
            opacity: safeIn,
            transform: `scale(${safeIn})`,
            display: "flex",
            alignItems: "center",
            gap: 12,
            padding: "12px 32px",
            background: BADGE.green.bg,
            border: `1px solid ${BORDER.success}`,
            borderRadius: RADIUS.full,
          }}
        >
          <span style={{ fontSize: 24, color: PRIM.green400 }}>✓</span>
          <span
            style={{
              fontFamily: FONT.code,
              fontSize: 24,
              fontWeight: "bold",
              color: BADGE.green.text,
              letterSpacing: 2,
            }}
          >
            SAFE
          </span>
        </div>
      </div>
    </AbsoluteFill>
  );
};
