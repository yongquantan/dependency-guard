import { Composition } from "remotion";
import { DepGuardDemo } from "./DepGuardDemo";
import { FPS, WIDTH, HEIGHT } from "./constants";

// Scenes: 150 + 180 + 60 + 150 + 135 + 150 = 825 frames
// Transitions: 15 + 9 + 15 + 15 + 15 = 69 frames overlap
// Total: 825 - 69 = 756 frames (~25.2s)
const TOTAL_FRAMES = 756;

export const RemotionRoot: React.FC = () => {
  return (
    <Composition
      id="DepGuardDemo"
      component={DepGuardDemo}
      durationInFrames={TOTAL_FRAMES}
      fps={FPS}
      width={WIDTH}
      height={HEIGHT}
    />
  );
};
