import React from "react";
import {
  AbsoluteFill,
  useCurrentFrame,
  useVideoConfig,
  interpolate,
  spring,
  Easing,
} from "remotion";
import { BG, TEXT, BORDER, FONT, RADIUS } from "../aegis-tokens";

export const AegisRewind: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Subtle horizontal line sweep
  const lineY = interpolate(frame, [0, 0.6 * fps], [1080, -20], {
    extrapolateRight: "clamp",
    easing: Easing.out(Easing.quad),
  });

  // Flash
  const flash = interpolate(frame, [0, 4, 0.4 * fps], [0.5, 0, 0], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // Text appears
  const textIn = spring({
    frame: frame - Math.floor(0.3 * fps),
    fps,
    config: { damping: 200 },
  });

  // Shield subtly rises
  const shieldIn = spring({
    frame: frame - Math.floor(0.6 * fps),
    fps,
    config: { damping: 15, stiffness: 120 },
  });

  return (
    <AbsoluteFill
      style={{
        background: BG.primary,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 24,
      }}
    >
      {/* Sweep line */}
      <div
        style={{
          position: "absolute",
          left: 0,
          right: 0,
          top: lineY,
          height: 1,
          background: BORDER.subtle,
        }}
      />

      {/* White flash */}
      <AbsoluteFill style={{ background: "#ffffff", opacity: flash }} />

      {/* Shield icon */}
      <div
        style={{
          opacity: shieldIn,
          transform: `translateY(${interpolate(shieldIn, [0, 1], [20, 0])}px)`,
          fontSize: 48,
        }}
      >
        🛡️
      </div>

      {/* "But what if you had a guard?" */}
      <div
        style={{
          opacity: textIn,
          transform: `translateY(${interpolate(textIn, [0, 1], [12, 0])}px)`,
          fontFamily: FONT.heading,
          fontSize: 36,
          color: TEXT.primary,
          textAlign: "center",
          fontWeight: "bold",
        }}
      >
        But what if you had a guard?
      </div>
    </AbsoluteFill>
  );
};
