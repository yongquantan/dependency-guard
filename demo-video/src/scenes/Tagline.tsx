import React from "react";
import {
  AbsoluteFill,
  useCurrentFrame,
  useVideoConfig,
  interpolate,
  spring,
  Sequence,
} from "remotion";
import { COLORS, MONO_FONT } from "../constants";

export const Tagline: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Shield icon bounce in
  const shieldIn = spring({
    frame,
    fps,
    config: { damping: 10, stiffness: 150 },
  });

  // Title text
  const titleIn = spring({
    frame: frame - Math.floor(0.3 * fps),
    fps,
    config: { damping: 200 },
  });

  // Subtitle
  const subtitleIn = interpolate(
    frame,
    [0.6 * fps, 1.2 * fps],
    [0, 1],
    { extrapolateRight: "clamp", extrapolateLeft: "clamp" }
  );

  // Features fade in one by one
  const feature1 = spring({
    frame: frame - Math.floor(1.5 * fps),
    fps,
    config: { damping: 200 },
  });
  const feature2 = spring({
    frame: frame - Math.floor(1.8 * fps),
    fps,
    config: { damping: 200 },
  });
  const feature3 = spring({
    frame: frame - Math.floor(2.1 * fps),
    fps,
    config: { damping: 200 },
  });

  // CTA
  const ctaIn = spring({
    frame: frame - Math.floor(3 * fps),
    fps,
    config: { damping: 12, stiffness: 180 },
  });

  return (
    <AbsoluteFill
      style={{
        background: COLORS.bg,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 24,
      }}
    >
      {/* Subtle gradient backdrop */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(ellipse at center, rgba(74, 222, 128, 0.06), transparent 60%)`,
        }}
      />

      {/* Shield */}
      <div
        style={{
          opacity: shieldIn,
          transform: `scale(${shieldIn})`,
          fontSize: 72,
        }}
      >
        🛡️
      </div>

      {/* Title */}
      <div
        style={{
          opacity: titleIn,
          transform: `translateY(${interpolate(titleIn, [0, 1], [20, 0])}px)`,
          fontFamily: MONO_FONT,
          fontSize: 64,
          fontWeight: "bold",
          color: COLORS.white,
          letterSpacing: -1,
        }}
      >
        DepGuard
      </div>

      {/* Subtitle */}
      <div
        style={{
          opacity: subtitleIn,
          fontFamily: MONO_FONT,
          fontSize: 24,
          color: COLORS.textDim,
          textAlign: "center",
          maxWidth: 700,
          lineHeight: 1.5,
        }}
      >
        Supply chain defense for AI coding agents.
        <br />
        Every install. Before it touches your machine.
      </div>

      {/* Feature pills */}
      <div
        style={{
          display: "flex",
          gap: 16,
          marginTop: 20,
        }}
      >
        {[
          { label: "Reputation Gating", opacity: feature1 },
          { label: "Sandbox Analysis", opacity: feature2 },
          { label: "Safe Suggestions", opacity: feature3 },
        ].map(({ label, opacity }) => (
          <div
            key={label}
            style={{
              opacity,
              transform: `translateY(${interpolate(opacity, [0, 1], [10, 0])}px)`,
              padding: "10px 22px",
              borderRadius: 50,
              border: `1px solid ${COLORS.green}`,
              fontFamily: MONO_FONT,
              fontSize: 16,
              color: COLORS.green,
              background: "rgba(74, 222, 128, 0.08)",
            }}
          >
            {label}
          </div>
        ))}
      </div>

      {/* CTA */}
      <Sequence from={Math.floor(3 * fps)} layout="none" premountFor={fps}>
        <div
          style={{
            opacity: ctaIn,
            transform: `scale(${ctaIn})`,
            marginTop: 32,
            padding: "16px 40px",
            borderRadius: 12,
            background: COLORS.green,
            fontFamily: MONO_FONT,
            fontSize: 22,
            fontWeight: "bold",
            color: COLORS.bg,
          }}
        >
          github.com/yongquantan/DepGuard
        </div>
      </Sequence>
    </AbsoluteFill>
  );
};
