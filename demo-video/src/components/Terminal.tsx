import React from "react";
import { COLORS, MONO_FONT } from "../constants";

type TerminalProps = {
  children: React.ReactNode;
  title?: string;
  opacity?: number;
  scale?: number;
};

export const Terminal: React.FC<TerminalProps> = ({
  children,
  title = "~/project",
  opacity = 1,
  scale = 1,
}) => {
  return (
    <div
      style={{
        opacity,
        transform: `scale(${scale})`,
        width: 900,
        borderRadius: 16,
        overflow: "hidden",
        border: `1px solid ${COLORS.terminalBorder}`,
        boxShadow: "0 25px 60px rgba(0,0,0,0.6)",
        fontFamily: MONO_FONT,
      }}
    >
      {/* Title bar */}
      <div
        style={{
          background: "#1a1a2e",
          padding: "12px 20px",
          display: "flex",
          alignItems: "center",
          gap: 8,
        }}
      >
        <div
          style={{
            width: 14,
            height: 14,
            borderRadius: "50%",
            background: "#ff5f57",
          }}
        />
        <div
          style={{
            width: 14,
            height: 14,
            borderRadius: "50%",
            background: "#febc2e",
          }}
        />
        <div
          style={{
            width: 14,
            height: 14,
            borderRadius: "50%",
            background: "#28c840",
          }}
        />
        <span
          style={{
            marginLeft: 12,
            color: COLORS.textDim,
            fontSize: 16,
          }}
        >
          {title}
        </span>
      </div>
      {/* Body */}
      <div
        style={{
          background: COLORS.terminalBg,
          padding: "24px 28px",
          minHeight: 200,
          fontSize: 22,
          lineHeight: 1.6,
          color: COLORS.text,
        }}
      >
        {children}
      </div>
    </div>
  );
};
