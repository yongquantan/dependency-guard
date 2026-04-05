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

type SignalProps = {
  icon: string;
  label: string;
  detail: string;
  delay: number;
};

const AttackSignal: React.FC<SignalProps> = ({ icon, label, detail, delay }) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const entrance = spring({
    frame: frame - delay,
    fps,
    config: { damping: 14, stiffness: 180 },
  });

  const glowPulse = interpolate(
    Math.sin((frame - delay) * 0.15),
    [-1, 1],
    [0.4, 1],
    { extrapolateRight: "clamp", extrapolateLeft: "clamp" }
  );

  return (
    <div
      style={{
        opacity: entrance,
        transform: `translateX(${interpolate(entrance, [0, 1], [60, 0])}px)`,
        display: "flex",
        alignItems: "center",
        gap: 20,
        padding: "16px 24px",
        background: `rgba(239, 68, 68, ${0.08 * glowPulse})`,
        border: `1px solid rgba(239, 68, 68, ${0.3 * glowPulse})`,
        borderRadius: 12,
        width: 750,
      }}
    >
      <div style={{ fontSize: 36 }}>{icon}</div>
      <div>
        <div
          style={{
            fontFamily: MONO_FONT,
            fontSize: 22,
            fontWeight: "bold",
            color: COLORS.red,
          }}
        >
          {label}
        </div>
        <div
          style={{
            fontFamily: MONO_FONT,
            fontSize: 16,
            color: COLORS.textDim,
            marginTop: 2,
          }}
        >
          {detail}
        </div>
      </div>
    </div>
  );
};

export const AttackVisualization: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Title entrance
  const titleIn = spring({
    frame,
    fps,
    config: { damping: 200 },
  });

  // Red danger overlay builds up
  const dangerOverlay = interpolate(frame, [0, 4 * fps], [0, 0.12], {
    extrapolateRight: "clamp",
    extrapolateLeft: "clamp",
  });

  // "COMPROMISED" stamp at the end
  const stampStart = 4 * fps;
  const stampIn = spring({
    frame: frame - stampStart,
    fps,
    config: { damping: 10, stiffness: 300 },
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
      {/* Danger overlay */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(circle at center, ${COLORS.redGlow}, transparent 70%)`,
          opacity: dangerOverlay,
        }}
      />

      {/* Title */}
      <div
        style={{
          fontFamily: MONO_FONT,
          fontSize: 28,
          color: COLORS.red,
          opacity: titleIn,
          marginBottom: 16,
          letterSpacing: 4,
          textTransform: "uppercase",
        }}
      >
        postinstall executing...
      </div>

      {/* Attack signals cascade in */}
      <Sequence from={Math.floor(0.5 * fps)} layout="none" premountFor={fps}>
        <AttackSignal
          icon="📁"
          label="Filesystem write: /tmp/.hidden_bin"
          detail="Dropped executable binary outside node_modules"
          delay={0}
        />
      </Sequence>

      <Sequence from={Math.floor(1.2 * fps)} layout="none" premountFor={fps}>
        <AttackSignal
          icon="🌐"
          label="Network: → 45.95.147.x:8443"
          detail="Outbound connection to non-registry host"
          delay={0}
        />
      </Sequence>

      <Sequence from={Math.floor(2 * fps)} layout="none" premountFor={fps}>
        <AttackSignal
          icon="🔑"
          label="Reading: ~/.ssh/id_rsa"
          detail="Harvesting SSH private keys"
          delay={0}
        />
      </Sequence>

      <Sequence from={Math.floor(2.8 * fps)} layout="none" premountFor={fps}>
        <AttackSignal
          icon="☁️"
          label="Reading: ~/.aws/credentials"
          detail="Exfiltrating cloud provider tokens"
          delay={0}
        />
      </Sequence>

      {/* COMPROMISED stamp */}
      <div
        style={{
          position: "absolute",
          opacity: stampIn,
          transform: `scale(${interpolate(stampIn, [0, 1], [3, 1])}) rotate(-12deg)`,
          fontFamily: MONO_FONT,
          fontSize: 80,
          fontWeight: "bold",
          color: COLORS.red,
          border: `6px solid ${COLORS.red}`,
          borderRadius: 12,
          padding: "8px 40px",
          textShadow: `0 0 60px ${COLORS.redGlow}`,
          boxShadow: `0 0 60px ${COLORS.redGlow}`,
        }}
      >
        COMPROMISED
      </div>
    </AbsoluteFill>
  );
};
