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

type SignalCardProps = {
  icon: string;
  title: string;
  detail: string;
  severity: "critical" | "high";
};

const SignalCard: React.FC<SignalCardProps> = ({ icon, title, detail, severity }) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const entrance = spring({
    frame,
    fps,
    config: { damping: 200 },
  });

  const badge = severity === "critical" ? BADGE.red : BADGE.yellow;

  return (
    <div
      style={{
        opacity: entrance,
        transform: `translateY(${interpolate(entrance, [0, 1], [12, 0])}px)`,
        display: "flex",
        alignItems: "center",
        gap: 16,
        padding: "16px 20px",
        background: BG.elevated,
        border: `1px solid ${BORDER.subtle}`,
        borderRadius: RADIUS.lg,
        boxShadow: SHADOW.elevation2,
        width: 720,
      }}
    >
      <div
        style={{
          width: 40,
          height: 40,
          borderRadius: RADIUS.md,
          background: badge.bg,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          fontSize: 20,
          flexShrink: 0,
        }}
      >
        {icon}
      </div>
      <div style={{ flex: 1 }}>
        <div style={{ fontFamily: FONT.code, fontSize: 16, fontWeight: "bold", color: badge.text }}>
          {title}
        </div>
        <div style={{ fontFamily: FONT.body, fontSize: 13, color: TEXT.secondary, marginTop: 2 }}>
          {detail}
        </div>
      </div>
      <div
        style={{
          fontFamily: FONT.code,
          fontSize: 11,
          fontWeight: "bold",
          color: badge.text,
          background: badge.bg,
          padding: "4px 10px",
          borderRadius: RADIUS.full,
          textTransform: "uppercase",
          letterSpacing: 0.6,
        }}
      >
        {severity}
      </div>
    </div>
  );
};

export const AegisAttack: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Header
  const headerIn = spring({
    frame,
    fps,
    config: { damping: 200 },
  });

  // COMPROMISED overlay
  const stampStart = Math.floor(4.5 * fps);
  const stampIn = spring({
    frame: frame - stampStart,
    fps,
    config: { damping: 12, stiffness: 300 },
  });

  // Red vignette builds
  const vignette = interpolate(frame, [0, 5 * fps], [0, 0.25], {
    extrapolateRight: "clamp",
  });

  return (
    <AbsoluteFill
      style={{
        background: BG.primary,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 16,
      }}
    >
      {/* Subtle red vignette */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(circle at center, transparent 40%, ${PRIM.red800} 100%)`,
          opacity: vignette,
        }}
      />

      {/* Header */}
      <div
        style={{
          opacity: headerIn,
          display: "flex",
          alignItems: "center",
          gap: 12,
          marginBottom: 16,
        }}
      >
        <div
          style={{
            width: 8,
            height: 8,
            borderRadius: RADIUS.full,
            background: PRIM.red400,
            boxShadow: `0 0 8px ${PRIM.red400}`,
          }}
        />
        <span
          style={{
            fontFamily: FONT.code,
            fontSize: 16,
            color: TEXT.attention,
            textTransform: "uppercase",
            letterSpacing: 1.5,
          }}
        >
          postinstall executing
        </span>
        <div
          style={{
            width: 8,
            height: 8,
            borderRadius: RADIUS.full,
            background: PRIM.red400,
            boxShadow: `0 0 8px ${PRIM.red400}`,
          }}
        />
      </div>

      {/* Signal cards cascade */}
      <Sequence from={Math.floor(0.5 * fps)} premountFor={fps} layout="none">
        <SignalCard
          icon="📁"
          title="/tmp/.hidden_bin — binary dropped"
          detail="Executable written outside node_modules"
          severity="critical"
        />
      </Sequence>

      <Sequence from={Math.floor(1.3 * fps)} premountFor={fps} layout="none">
        <SignalCard
          icon="🌐"
          title="→ 45.95.147.x:8443 — outbound connection"
          detail="Non-registry network activity detected"
          severity="critical"
        />
      </Sequence>

      <Sequence from={Math.floor(2.1 * fps)} premountFor={fps} layout="none">
        <SignalCard
          icon="🔑"
          title="~/.ssh/id_rsa — read access"
          detail="SSH private key harvesting"
          severity="high"
        />
      </Sequence>

      <Sequence from={Math.floor(2.9 * fps)} premountFor={fps} layout="none">
        <SignalCard
          icon="☁️"
          title="~/.aws/credentials — read access"
          detail="Cloud provider token exfiltration"
          severity="high"
        />
      </Sequence>

      {/* COMPROMISED stamp */}
      <div
        style={{
          position: "absolute",
          opacity: stampIn,
          transform: `scale(${interpolate(stampIn, [0, 1], [2.5, 1])}) rotate(-8deg)`,
          fontFamily: FONT.heading,
          fontSize: 64,
          fontWeight: "bold",
          color: PRIM.red400,
          border: `3px solid ${PRIM.red400}`,
          borderRadius: RADIUS.lg,
          padding: "8px 40px",
          letterSpacing: 2,
        }}
      >
        COMPROMISED
      </div>
    </AbsoluteFill>
  );
};
