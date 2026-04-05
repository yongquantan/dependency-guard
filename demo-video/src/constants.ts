export const FPS = 30;
export const WIDTH = 1080;
export const HEIGHT = 1080;

// Color palette — dark terminal aesthetic with security red/green accents
export const COLORS = {
  bg: "#0a0a0f",
  terminalBg: "#12121a",
  terminalBorder: "#2a2a3a",
  text: "#e0e0e8",
  textDim: "#6a6a7a",
  green: "#4ade80",
  red: "#ef4444",
  redGlow: "#ff2222",
  amber: "#f59e0b",
  blue: "#3b82f6",
  purple: "#a855f7",
  cyan: "#22d3ee",
  white: "#ffffff",
};

// Load fonts from Google Fonts
import { loadFont } from "@remotion/google-fonts/JetBrainsMono";
import { loadFont as loadInter } from "@remotion/google-fonts/Inter";

const { fontFamily } = loadFont("normal", {
  weights: ["400", "700"],
  subsets: ["latin"],
});

export const MONO_FONT = fontFamily;

const { fontFamily: interFamily } = loadInter("normal", {
  weights: ["400", "600"],
  subsets: ["latin"],
});

export const SANS_FONT = interFamily;
