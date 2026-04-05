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

const ScoreBadge: React.FC<{ delay: number }> = ({ delay }) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const entrance = spring({
    frame: frame - delay,
    fps,
    config: { damping: 12, stiffness: 200 },
  });

  return (
    <div
      style={{
        opacity: entrance,
        transform: `scale(${entrance})`,
        display: "flex",
        alignItems: "center",
        gap: 16,
        padding: "14px 24px",
        background: "rgba(239, 68, 68, 0.1)",
        border: `1px solid ${COLORS.red}`,
        borderRadius: 12,
        width: 400,
      }}
    >
      <div
        style={{
          fontFamily: MONO_FONT,
          fontSize: 48,
          fontWeight: "bold",
          color: COLORS.red,
        }}
      >
        39
      </div>
      <div>
        <div
          style={{
            fontFamily: MONO_FONT,
            fontSize: 16,
            color: COLORS.textDim,
          }}
        >
          Socket.dev score
        </div>
        <div
          style={{
            fontFamily: MONO_FONT,
            fontSize: 20,
            fontWeight: "bold",
            color: COLORS.red,
            marginTop: 2,
          }}
        >
          MALWARE DETECTED
        </div>
      </div>
    </div>
  );
};

export const DepGuardBlock: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const terminalIn = interpolate(frame, [0, 0.5 * fps], [0, 1], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // Shield icon entrance
  const shieldStart = 0.3 * fps;
  const shieldIn = spring({
    frame: frame - shieldStart,
    fps,
    config: { damping: 10, stiffness: 200 },
  });

  // DENIED stamp
  const deniedStart = 3.5 * fps;
  const deniedIn = spring({
    frame: frame - deniedStart,
    fps,
    config: { damping: 10, stiffness: 300 },
  });

  // Green glow
  const greenGlow = interpolate(frame, [0, 3 * fps], [0, 0.08], {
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
      }}
    >
      {/* Keyboard click sounds synced to typing */}
      <KeyboardClicks
        text="npm install axios@1.14.1"
        startFrame={Math.floor(0.6 * fps)}
        charsPerFrame={0.8}
        volume={0.5}
      />

      {/* Subtle green safety glow */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(circle at center, ${COLORS.green}, transparent 70%)`,
          opacity: greenGlow,
        }}
      />

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 32,
        }}
      >
        {/* DepGuard shield badge */}
        <div
          style={{
            opacity: shieldIn,
            transform: `scale(${shieldIn})`,
            display: "flex",
            alignItems: "center",
            gap: 14,
            padding: "10px 28px",
            background: "rgba(74, 222, 128, 0.1)",
            border: `1px solid ${COLORS.green}`,
            borderRadius: 50,
          }}
        >
          <div style={{ fontSize: 28 }}>🛡️</div>
          <div
            style={{
              fontFamily: MONO_FONT,
              fontSize: 22,
              fontWeight: "bold",
              color: COLORS.green,
            }}
          >
            DepGuard intercepted
          </div>
        </div>

        {/* Terminal with command */}
        <Terminal opacity={terminalIn} title="~/project">
          <TypewriterText
            text="npm install axios@1.14.1"
            prefix="$"
            prefixColor={COLORS.green}
            startFrame={Math.floor(0.6 * fps)}
            charsPerFrame={0.8}
            fontSize={24}
          />

          {/* DepGuard output */}
          <Sequence from={Math.floor(1.8 * fps)} layout="none" premountFor={fps}>
            <div style={{ marginTop: 12 }}>
              <span style={{ color: COLORS.amber, fontSize: 18 }}>
                ⚡ Checking package reputation...
              </span>
            </div>
          </Sequence>
        </Terminal>

        {/* Score badge + malware detection */}
        <Sequence from={Math.floor(2.3 * fps)} layout="none" premountFor={fps}>
          <ScoreBadge delay={0} />
        </Sequence>

        {/* DENIED stamp */}
        <div
          style={{
            position: "absolute",
            opacity: deniedIn,
            transform: `scale(${interpolate(deniedIn, [0, 1], [3, 1])}) rotate(-8deg)`,
            fontFamily: MONO_FONT,
            fontSize: 72,
            fontWeight: "bold",
            color: COLORS.red,
            border: `5px solid ${COLORS.red}`,
            borderRadius: 12,
            padding: "6px 36px",
            textShadow: `0 0 40px ${COLORS.redGlow}`,
            boxShadow: `0 0 40px rgba(239, 68, 68, 0.3)`,
          }}
        >
          DENIED
        </div>
      </div>
    </AbsoluteFill>
  );
};
