import React from "react";
import { TransitionSeries, linearTiming } from "@remotion/transitions";
import { fade } from "@remotion/transitions/fade";
import { ColdOpen } from "./scenes/ColdOpen";
import { AttackVisualization } from "./scenes/AttackVisualization";
import { RewindTransition } from "./scenes/RewindTransition";
import { DepGuardBlock } from "./scenes/DepGuardBlock";
import { SandboxScene } from "./scenes/SandboxScene";
import { SafeVersion } from "./scenes/SafeVersion";
import { Tagline } from "./scenes/Tagline";
import { FPS } from "./constants";

export const DepGuardDemo: React.FC = () => {
  const t = Math.floor(0.5 * FPS); // 15 frames
  const tShort = Math.floor(0.3 * FPS); // 9 frames

  return (
    <TransitionSeries>
      {/* Scene 1: Cold open — terminal + "1.1s" countdown (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <ColdOpen />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 2: Attack visualization — signals cascade in (6s) */}
      <TransitionSeries.Sequence durationInFrames={6 * FPS}>
        <AttackVisualization />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: tShort })}
      />

      {/* Scene 3: Rewind transition — glitch + "what if" (2s) */}
      <TransitionSeries.Sequence durationInFrames={2 * FPS}>
        <RewindTransition />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 4: DepGuard intercepts — score + DENIED (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <DepGuardBlock />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 5: SANDBOX — the money shot (10s) */}
      <TransitionSeries.Sequence durationInFrames={10 * FPS}>
        <SandboxScene />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 6: Safe version suggestion + clean install (4.5s) */}
      <TransitionSeries.Sequence durationInFrames={Math.floor(4.5 * FPS)}>
        <SafeVersion />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: t })}
      />

      {/* Scene 7: Tagline + CTA (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <Tagline />
      </TransitionSeries.Sequence>
    </TransitionSeries>
  );
};
