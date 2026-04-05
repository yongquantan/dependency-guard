import React from "react";
import {
  AbsoluteFill,
  useCurrentFrame,
  useVideoConfig,
  interpolate,
  spring,
  Sequence,
} from "remotion";
import { Terminal } from "../components/Terminal";
import { TypewriterText } from "../components/TypewriterText";
import { KeyboardClicks } from "../components/KeyboardClicks";
import { COLORS, MONO_FONT } from "../constants";

export const SafeVersion: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const terminalIn = interpolate(frame, [0, 0.4 * fps], [0, 1], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // Checkmark entrance
  const checkStart = 2.5 * fps;
  const checkIn = spring({
    frame: frame - checkStart,
    fps,
    config: { damping: 10, stiffness: 200 },
  });

  return (
    <AbsoluteFill
      style={{
        background: COLORS.bg,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      {/* Keyboard click sounds synced to typing */}
      <KeyboardClicks
        text="npm install axios@1.7.9"
        startFrame={Math.floor(0.8 * fps)}
        charsPerFrame={0.7}
        volume={0.5}
      />

      {/* Green glow */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(circle at center, ${COLORS.green}, transparent 70%)`,
          opacity: interpolate(frame, [2 * fps, 3 * fps], [0, 0.1], {
            extrapolateRight: "clamp",
            extrapolateLeft: "clamp",
          }),
        }}
      />

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 40,
        }}
      >
        {/* Suggestion card */}
        <div
          style={{
            opacity: terminalIn,
            padding: "20px 36px",
            background: "rgba(74, 222, 128, 0.08)",
            border: `1px solid rgba(74, 222, 128, 0.3)`,
            borderRadius: 12,
            fontFamily: MONO_FONT,
            textAlign: "center",
          }}
        >
          <div style={{ fontSize: 18, color: COLORS.textDim, marginBottom: 8 }}>
            DepGuard suggests a safe version:
          </div>
          <div style={{ fontSize: 32, color: COLORS.green, fontWeight: "bold" }}>
            axios@1.7.9
          </div>
        </div>

        {/* Terminal showing successful install */}
        <Terminal opacity={terminalIn} title="~/project">
          <TypewriterText
            text="npm install axios@1.7.9"
            prefix="$"
            prefixColor={COLORS.green}
            startFrame={Math.floor(0.8 * fps)}
            charsPerFrame={0.7}
            fontSize={24}
          />

          <Sequence from={Math.floor(2 * fps)} layout="none" premountFor={fps}>
            <div style={{ marginTop: 12 }}>
              <span style={{ color: COLORS.green, fontSize: 18 }}>
                ✓ Reputation: 92/100 — clean
              </span>
            </div>
          </Sequence>

          <Sequence from={Math.floor(2.3 * fps)} layout="none" premountFor={fps}>
            <div style={{ marginTop: 4 }}>
              <span style={{ color: COLORS.green, fontSize: 18 }}>
                ✓ Sandbox: 0 signals — clean
              </span>
            </div>
          </Sequence>

          <Sequence from={Math.floor(2.6 * fps)} layout="none" premountFor={fps}>
            <div style={{ marginTop: 4 }}>
              <span style={{ color: COLORS.green, fontSize: 18 }}>
                ✓ Install allowed
              </span>
            </div>
          </Sequence>
        </Terminal>

        {/* Big checkmark */}
        <div
          style={{
            opacity: checkIn,
            transform: `scale(${checkIn})`,
            fontSize: 64,
            color: COLORS.green,
            fontFamily: MONO_FONT,
            fontWeight: "bold",
            display: "flex",
            alignItems: "center",
            gap: 16,
          }}
        >
          <span style={{ fontSize: 56 }}>✓</span>
          <span style={{ fontSize: 36 }}>SAFE</span>
        </div>
      </div>
    </AbsoluteFill>
  );
};
