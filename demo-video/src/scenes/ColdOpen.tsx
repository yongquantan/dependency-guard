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

export const ColdOpen: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Terminal fades in
  const terminalOpacity = interpolate(frame, [0, 0.5 * fps], [0, 1], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  const terminalScale = interpolate(frame, [0, 0.5 * fps], [0.95, 1], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // Countdown appears after typing finishes (~frame 60)
  const countdownStart = 2.5 * fps;
  const countdownIn = spring({
    frame: frame - countdownStart,
    fps,
    config: { damping: 12, stiffness: 200 },
  });

  // Red flash pulse on countdown
  const pulseOpacity =
    frame > countdownStart
      ? interpolate(
          Math.sin((frame - countdownStart) * 0.3),
          [-1, 1],
          [0, 0.15],
          { extrapolateRight: "clamp", extrapolateLeft: "clamp" }
        )
      : 0;

  return (
    <AbsoluteFill
      style={{
        background: COLORS.bg,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      {/* Subtle red pulse overlay */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(circle at center, ${COLORS.redGlow}, transparent 70%)`,
          opacity: pulseOpacity,
        }}
      />

      {/* Keyboard click sounds synced to typing */}
      <KeyboardClicks
        text="npm install axios@1.14.1"
        startFrame={Math.floor(0.5 * fps)}
        charsPerFrame={0.5}
        volume={0.5}
      />

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 50,
        }}
      >
        <Terminal opacity={terminalOpacity} scale={terminalScale}>
          <TypewriterText
            text="npm install axios@1.14.1"
            prefix="$"
            prefixColor={COLORS.green}
            startFrame={Math.floor(0.5 * fps)}
            charsPerFrame={0.5}
            fontSize={26}
          />

          {/* Fake npm output after typing */}
          <Sequence from={Math.floor(2 * fps)} layout="none" premountFor={fps}>
            <div style={{ marginTop: 16 }}>
              <span style={{ color: COLORS.textDim, fontSize: 20 }}>
                added 12 packages in 1.1s
              </span>
            </div>
          </Sequence>
        </Terminal>

        {/* Countdown timer */}
        <div
          style={{
            opacity: countdownIn,
            transform: `scale(${countdownIn})`,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: 12,
          }}
        >
          <div
            style={{
              fontFamily: MONO_FONT,
              fontSize: 96,
              fontWeight: "bold",
              color: COLORS.red,
              textShadow: `0 0 40px ${COLORS.redGlow}`,
              letterSpacing: -2,
            }}
          >
            1.1s
          </div>
          <div
            style={{
              fontFamily: MONO_FONT,
              fontSize: 22,
              color: COLORS.textDim,
              textAlign: "center",
              maxWidth: 600,
            }}
          >
            That's how long it takes for a RAT to execute
            <br />
            during npm install
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};
