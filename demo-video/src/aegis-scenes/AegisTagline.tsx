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

export const AegisTagline: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Shield
  const shieldIn = spring({
    frame,
    fps,
    config: { damping: 12, stiffness: 150 },
  });

  // Title
  const titleIn = spring({
    frame: frame - Math.floor(0.3 * fps),
    fps,
    config: { damping: 200 },
  });

  // Subtitle
  const subIn = interpolate(frame, [0.7 * fps, 1.3 * fps], [0, 1], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // Feature badges
  const f1 = spring({ frame: frame - Math.floor(1.6 * fps), fps, config: { damping: 200 } });
  const f2 = spring({ frame: frame - Math.floor(1.9 * fps), fps, config: { damping: 200 } });
  const f3 = spring({ frame: frame - Math.floor(2.2 * fps), fps, config: { damping: 200 } });

  // CTA button
  const ctaIn = spring({
    frame: frame - Math.floor(3 * fps),
    fps,
    config: { damping: 14, stiffness: 180 },
  });

  const features = [
    { label: "Reputation Gating", badge: BADGE.blue, opacity: f1 },
    { label: "Sandbox Analysis", badge: BADGE.purple, opacity: f2 },
    { label: "Safe Suggestions", badge: BADGE.green, opacity: f3 },
  ];

  return (
    <AbsoluteFill
      style={{
        background: BG.primary,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 20,
      }}
    >
      {/* Shield */}
      <div
        style={{
          opacity: shieldIn,
          transform: `scale(${shieldIn})`,
          fontSize: 64,
        }}
      >
        🛡️
      </div>

      {/* Product name — serif heading */}
      <div
        style={{
          opacity: titleIn,
          transform: `translateY(${interpolate(titleIn, [0, 1], [16, 0])}px)`,
          fontFamily: FONT.heading,
          fontSize: 56,
          fontWeight: "bold",
          color: TEXT.primary,
          letterSpacing: -0.6,
        }}
      >
        DepGuard
      </div>

      {/* Subtitle */}
      <div
        style={{
          opacity: subIn,
          fontFamily: FONT.body,
          fontSize: 20,
          color: TEXT.secondary,
          textAlign: "center",
          lineHeight: 1.5,
          maxWidth: 600,
        }}
      >
        Supply chain defense for AI coding agents.
        <br />
        Every install. Before it touches your machine.
      </div>

      {/* Feature badges — Aegis badge styling */}
      <div style={{ display: "flex", gap: 12, marginTop: 16 }}>
        {features.map(({ label, badge, opacity }) => (
          <div
            key={label}
            style={{
              opacity,
              transform: `translateY(${interpolate(opacity, [0, 1], [8, 0])}px)`,
              padding: "8px 18px",
              borderRadius: RADIUS.full,
              background: badge.bg,
              fontFamily: FONT.code,
              fontSize: 13,
              fontWeight: "bold",
              color: badge.text,
              letterSpacing: 0.3,
            }}
          >
            {label}
          </div>
        ))}
      </div>

      {/* CTA button — Aegis primary button (inverted in dark mode) */}
      <Sequence from={Math.floor(3 * fps)} layout="none" premountFor={fps}>
        <div
          style={{
            opacity: ctaIn,
            transform: `scale(${ctaIn})`,
            marginTop: 28,
            padding: "14px 36px",
            borderRadius: RADIUS.md,
            background: BG.inverse,
            fontFamily: FONT.code,
            fontSize: 18,
            fontWeight: "bold",
            color: TEXT.onPrimary,
            boxShadow: SHADOW.elevation2,
          }}
        >
          github.com/yongquantan/DepGuard
        </div>
      </Sequence>
    </AbsoluteFill>
  );
};
