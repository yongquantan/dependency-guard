import React from "react";
import { useCurrentFrame, useVideoConfig, interpolate } from "remotion";
import { COLORS, MONO_FONT } from "../constants";

type TypewriterTextProps = {
  text: string;
  startFrame?: number;
  charsPerFrame?: number;
  color?: string;
  fontSize?: number;
  showCursor?: boolean;
  prefix?: string;
  prefixColor?: string;
};

export const TypewriterText: React.FC<TypewriterTextProps> = ({
  text,
  startFrame = 0,
  charsPerFrame = 0.6,
  color = COLORS.text,
  fontSize = 22,
  showCursor = true,
  prefix = "",
  prefixColor = COLORS.green,
}) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const elapsed = Math.max(0, frame - startFrame);
  const charsToShow = Math.min(
    Math.floor(elapsed * charsPerFrame),
    text.length
  );
  const visibleText = text.slice(0, charsToShow);
  const isDone = charsToShow >= text.length;

  // Blinking cursor
  const cursorOpacity =
    showCursor && !isDone ? (Math.floor(frame / (fps * 0.4)) % 2 === 0 ? 1 : 0) : 0;

  return (
    <div style={{ fontFamily: MONO_FONT, fontSize, display: "flex" }}>
      {prefix && (
        <span style={{ color: prefixColor, marginRight: 8 }}>{prefix}</span>
      )}
      <span style={{ color }}>{visibleText}</span>
      <span
        style={{
          color: COLORS.green,
          opacity: cursorOpacity,
          marginLeft: 2,
        }}
      >
        |
      </span>
    </div>
  );
};
