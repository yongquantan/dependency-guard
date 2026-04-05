import { Composition, Folder } from "remotion";
import { DepGuardDemo } from "./DepGuardDemo";
import { AegisDemo } from "./AegisDemo";
import { FPS, WIDTH, HEIGHT } from "./constants";

// Both versions share same scene durations
// Scenes: 150 + 180 + 60 + 150 + 135 + 150 = 825 frames
// Transitions: 15 + 9 + 15 + 15 + 15 = 69 frames overlap
// Total: 825 - 69 = 756 frames (~25.2s)
const TOTAL_FRAMES = 756;

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Folder name="DepGuard-Demo">
        <Composition
          id="DepGuardDemo"
          component={DepGuardDemo}
          durationInFrames={TOTAL_FRAMES}
          fps={FPS}
          width={WIDTH}
          height={HEIGHT}
        />
        <Composition
          id="AegisDemo"
          component={AegisDemo}
          durationInFrames={TOTAL_FRAMES}
          fps={FPS}
          width={WIDTH}
          height={HEIGHT}
        />
      </Folder>
    </>
  );
};
