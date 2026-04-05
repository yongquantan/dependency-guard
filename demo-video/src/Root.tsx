import { Composition, Folder } from "remotion";
import { DepGuardDemo } from "./DepGuardDemo";
import { AegisDemo } from "./AegisDemo";
import { FPS, WIDTH, HEIGHT } from "./constants";

// DepGuardDemo (with sandbox scene):
// Scenes: 150 + 180 + 60 + 150 + 300 + 135 + 150 = 1125 frames
// Transitions: 15 + 9 + 15 + 15 + 15 + 15 = 84 frames overlap
// Total: 1125 - 84 = 1041 frames (~34.7s)
const DEPGUARD_FRAMES = 1041;

// AegisDemo (original scene durations):
// Scenes: 150 + 180 + 60 + 150 + 135 + 150 = 825 frames
// Transitions: 15 + 9 + 15 + 15 + 15 = 69 frames overlap
// Total: 825 - 69 = 756 frames (~25.2s)
const AEGIS_FRAMES = 756;

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Folder name="DepGuard-Demo">
        <Composition
          id="DepGuardDemo"
          component={DepGuardDemo}
          durationInFrames={DEPGUARD_FRAMES}
          fps={FPS}
          width={WIDTH}
          height={HEIGHT}
        />
        <Composition
          id="AegisDemo"
          component={AegisDemo}
          durationInFrames={AEGIS_FRAMES}
          fps={FPS}
          width={WIDTH}
          height={HEIGHT}
        />
      </Folder>
    </>
  );
};
