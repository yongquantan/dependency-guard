import React from "react";
import { Audio } from "@remotion/media";
import { Sequence, staticFile, useVideoConfig } from "remotion";

type KeyboardClicksProps = {
  text: string;
  startFrame: number;
  charsPerFrame: number;
  volume?: number;
};

/**
 * Renders an <Audio> click for each character typed.
 * Alternates between two click variants for realism.
 */
export const KeyboardClicks: React.FC<KeyboardClicksProps> = ({
  text,
  startFrame,
  charsPerFrame,
  volume = 0.6,
}) => {
  const { fps } = useVideoConfig();

  // Calculate the frame each character appears on
  const clickFrames: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const charFrame = startFrame + Math.floor(i / charsPerFrame);
    // Avoid duplicate frames (multiple chars same frame)
    if (clickFrames.length === 0 || charFrame !== clickFrames[clickFrames.length - 1]) {
      clickFrames.push(charFrame);
    }
  }

  return (
    <>
      {clickFrames.map((frame, i) => (
        <Sequence key={i} from={frame} durationInFrames={Math.floor(0.1 * fps)} layout="none" premountFor={2}>
          <Audio
            src={staticFile(i % 2 === 0 ? "click1.wav" : "click2.wav")}
            volume={volume}
          />
        </Sequence>
      ))}
    </>
  );
};
