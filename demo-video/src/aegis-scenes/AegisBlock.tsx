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

export const AegisBlock: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Shield badge top
  const shieldIn = spring({
    frame,
    fps,
    config: { damping: 200 },
  });

  // Terminal card
  const cardIn = spring({
    frame: frame - Math.floor(0.2 * fps),
    fps,
    config: { damping: 200 },
  });

  // Typing
  const typingStart = Math.floor(0.7 * fps);
  const command = "npm install axios@1.14.1";
  const elapsed = Math.max(0, frame - typingStart);
  const charsToShow = Math.min(Math.floor(elapsed * 0.8), command.length);
  const visibleCmd = command.slice(0, charsToShow);

  // Score card
  const scoreStart = Math.floor(2.2 * fps);
  const scoreIn = spring({
    frame: frame - scoreStart,
    fps,
    config: { damping: 14, stiffness: 180 },
  });

  // DENIED badge
  const deniedStart = Math.floor(3.5 * fps);
  const deniedIn = spring({
    frame: frame - deniedStart,
    fps,
    config: { damping: 10, stiffness: 250 },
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
        {/* DepGuard intercepted — pill badge */}
        <div
          style={{
            opacity: shieldIn,
            transform: `translateY(${interpolate(shieldIn, [0, 1], [8, 0])}px)`,
            display: "flex",
            alignItems: "center",
            gap: 10,
            padding: "8px 20px",
            background: BADGE.green.bg,
            border: `1px solid ${BORDER.success}`,
            borderRadius: RADIUS.full,
          }}
        >
          <span style={{ fontSize: 20 }}>🛡️</span>
          <span
            style={{
              fontFamily: FONT.code,
              fontSize: 15,
              fontWeight: "bold",
              color: BADGE.green.text,
            }}
          >
            DepGuard intercepted
          </span>
        </div>

        {/* Terminal card */}
        <div
          style={{
            opacity: cardIn,
            transform: `translateY(${interpolate(cardIn, [0, 1], [12, 0])}px)`,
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

            <Sequence from={Math.floor(1.8 * fps)} layout="none" premountFor={fps}>
              <div style={{ marginTop: 12, fontFamily: FONT.code, fontSize: 15, color: TEXT.warning }}>
                Checking package reputation...
              </div>
            </Sequence>
          </div>
        </div>

        {/* Score card */}
        <div
          style={{
            opacity: scoreIn,
            transform: `scale(${scoreIn})`,
            display: "flex",
            alignItems: "center",
            gap: 20,
            padding: "18px 28px",
            background: BG.elevated,
            border: `1px solid ${BORDER.attention}`,
            borderRadius: RADIUS.lg,
            boxShadow: SHADOW.elevation2,
            width: 480,
          }}
        >
          {/* Score circle */}
          <div
            style={{
              width: 56,
              height: 56,
              borderRadius: RADIUS.full,
              background: BADGE.red.bg,
              border: `2px solid ${PRIM.red400}`,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontFamily: FONT.code,
              fontSize: 24,
              fontWeight: "bold",
              color: BADGE.red.text,
              flexShrink: 0,
            }}
          >
            39
          </div>
          <div>
            <div style={{ fontFamily: FONT.body, fontSize: 14, color: TEXT.secondary }}>
              Socket.dev reputation score
            </div>
            <div
              style={{
                fontFamily: FONT.code,
                fontSize: 18,
                fontWeight: "bold",
                color: BADGE.red.text,
                marginTop: 4,
                display: "flex",
                alignItems: "center",
                gap: 8,
              }}
            >
              <div
                style={{
                  width: 8,
                  height: 8,
                  borderRadius: RADIUS.full,
                  background: PRIM.red400,
                }}
              />
              MALWARE DETECTED
            </div>
          </div>
        </div>

        {/* DENIED stamp */}
        <div
          style={{
            position: "absolute",
            opacity: deniedIn,
            transform: `scale(${interpolate(deniedIn, [0, 1], [2.5, 1])}) rotate(-6deg)`,
            fontFamily: FONT.heading,
            fontSize: 60,
            fontWeight: "bold",
            color: PRIM.red400,
            border: `3px solid ${PRIM.red400}`,
            borderRadius: RADIUS.lg,
            padding: "6px 36px",
            letterSpacing: 3,
          }}
        >
          DENIED
        </div>
      </div>
    </AbsoluteFill>
  );
};
