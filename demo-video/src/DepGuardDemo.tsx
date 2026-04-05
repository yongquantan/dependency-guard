import React from "react";
import { TransitionSeries, linearTiming } from "@remotion/transitions";
import { fade } from "@remotion/transitions/fade";
import { ColdOpen } from "./scenes/ColdOpen";
import { AttackVisualization } from "./scenes/AttackVisualization";
import { RewindTransition } from "./scenes/RewindTransition";
import { DepGuardBlock } from "./scenes/DepGuardBlock";
import { SafeVersion } from "./scenes/SafeVersion";
import { Tagline } from "./scenes/Tagline";
import { FPS } from "./constants";

export const DepGuardDemo: React.FC = () => {
  const transitionDuration = Math.floor(0.5 * FPS); // 0.5s transitions

  return (
    <TransitionSeries>
      {/* Scene 1: Cold open — terminal + "1.1s" countdown (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <ColdOpen />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: transitionDuration })}
      />

      {/* Scene 2: Attack visualization — signals cascade in (6s) */}
      <TransitionSeries.Sequence durationInFrames={6 * FPS}>
        <AttackVisualization />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: Math.floor(0.3 * FPS) })}
      />

      {/* Scene 3: Rewind transition — glitch + "what if" (2s) */}
      <TransitionSeries.Sequence durationInFrames={2 * FPS}>
        <RewindTransition />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: transitionDuration })}
      />

      {/* Scene 4: DepGuard intercepts — score + DENIED (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <DepGuardBlock />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: transitionDuration })}
      />

      {/* Scene 5: Safe version suggestion + clean install (4.5s) */}
      <TransitionSeries.Sequence durationInFrames={Math.floor(4.5 * FPS)}>
        <SafeVersion />
      </TransitionSeries.Sequence>

      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: transitionDuration })}
      />

      {/* Scene 6: Tagline + CTA (5s) */}
      <TransitionSeries.Sequence durationInFrames={5 * FPS}>
        <Tagline />
      </TransitionSeries.Sequence>
    </TransitionSeries>
  );
};
