import React from "react";
import { TransitionSeries, linearTiming } from "@remotion/transitions";
import { fade } from "@remotion/transitions/fade";
import { AegisColdOpen } from "./aegis-scenes/AegisColdOpen";
import { AegisAttack } from "./aegis-scenes/AegisAttack";
import { AegisRewind } from "./aegis-scenes/AegisRewind";
import { AegisBlock } from "./aegis-scenes/AegisBlock";
import { AegisSafeVersion } from "./aegis-scenes/AegisSafeVersion";
import { AegisTagline } from "./aegis-scenes/AegisTagline";

const FPS = 30;

export const AegisDemo: React.FC = () => {
  const t = Math.floor(0.5 * FPS); // standard transition: 15 frames
  const tShort = Math.floor(0.3 * FPS); // quick transition: 9 frames

  return (
    <TransitionSeries>
      {/* Scene 1: Cold open (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <AegisColdOpen />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 2: Attack signals (6s) */}
      <TransitionSeries.Sequence durationInFrames={6 * FPS}>
        <AegisAttack />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: tShort })}
      />

      {/* Scene 3: Rewind / "what if" (2s) */}
      <TransitionSeries.Sequence durationInFrames={2 * FPS}>
        <AegisRewind />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 4: DepGuard blocks it (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <AegisBlock />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 5: Safe version (4.5s) */}
      <TransitionSeries.Sequence durationInFrames={Math.floor(4.5 * FPS)}>
        <AegisSafeVersion />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 6: Tagline + CTA (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <AegisTagline />
      </TransitionSeries.Sequence>
    </TransitionSeries>
  );
};
