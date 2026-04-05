import React from "react";
import {
  AbsoluteFill,
  useCurrentFrame,
  useVideoConfig,
  interpolate,
  Easing,
} from "remotion";
import { COLORS, MONO_FONT } from "../constants";

export const RewindTransition: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Fast scanline effect
  const scanlineY = interpolate(frame, [0, 1 * fps], [1080, -200], {
    extrapolateRight: "clamp",
    easing: Easing.inOut(Easing.quad),
  });

  // Screen "glitch" — horizontal offset shake
  const glitchX =
    frame < 0.6 * fps
      ? Math.sin(frame * 8) * interpolate(frame, [0, 0.6 * fps], [30, 0], {
          extrapolateRight: "clamp",
        })
      : 0;

  // "But what if..." text fades in
  const textIn = interpolate(frame, [0.4 * fps, 0.9 * fps], [0, 1], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // Overall brightness flash
  const flash = interpolate(frame, [0, 0.15 * fps, 0.5 * fps], [0.8, 0, 0], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  return (
    <AbsoluteFill
      style={{
        background: COLORS.bg,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        transform: `translateX(${glitchX}px)`,
      }}
    >
      {/* Scanline */}
      <div
        style={{
          position: "absolute",
          left: 0,
          right: 0,
          top: scanlineY,
          height: 4,
          background: `linear-gradient(90deg, transparent, ${COLORS.cyan}, transparent)`,
          boxShadow: `0 0 30px ${COLORS.cyan}`,
        }}
      />

      {/* White flash */}
      <AbsoluteFill
        style={{
          background: "white",
          opacity: flash,
        }}
      />

      {/* "But what if..." text */}
      <div
        style={{
          opacity: textIn,
          fontFamily: MONO_FONT,
          fontSize: 42,
          color: COLORS.text,
          textAlign: "center",
        }}
      >
        But what if you had a guard?
      </div>
    </AbsoluteFill>
  );
};
