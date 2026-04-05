/**
 * Aegis Design System tokens for Remotion (dark mode).
 * Faithfully maps from aegis-design-system/globals.css dark scope.
 */

import { loadFont as loadJetBrains } from "@remotion/google-fonts/JetBrainsMono";
import { loadFont as loadGeist } from "@remotion/google-fonts/Geist";
import { loadFont as loadLora } from "@remotion/google-fonts/Lora";

// Heading: Lora as stand-in for New York Large (both are elegant serifs)
const { fontFamily: headingFont } = loadLora("normal", {
  weights: ["400", "700"],
  subsets: ["latin"],
});

// Body: Geist (exact match to Aegis spec)
const { fontFamily: bodyFont } = loadGeist("normal", {
  weights: ["400", "600"],
  subsets: ["latin"],
});

// Code/Label: JetBrains Mono (exact match to Aegis spec)
const { fontFamily: codeFont } = loadJetBrains("normal", {
  weights: ["400", "700"],
  subsets: ["latin"],
});

export const FONT = {
  heading: headingFont,
  body: bodyFont,
  code: codeFont,
};

// Dark mode semantic tokens from globals.css .dark {}
export const BG = {
  primary: "#000000",
  secondary: "#191919",
  tertiary: "#616161",
  inverse: "#ffffff",
  accent: "#4d93fc",
  accentLight: "#002a69",
  attention: "#ff5c5c",
  attentionLight: "#570303",
  success: "#3cc14e",
  successLight: "#0c310d",
  warning: "#553b06",
  disabled: "#616161",
  elevated: "#191919",
  elevatedSecondary: "#000000",
};

export const TEXT = {
  primary: "#f7f7f7",
  onPrimary: "#000000",
  secondary: "#8f8f8f",
  disabled: "#363636",
  icon: "#616161",
  accent: "#84b4fb",
  attention: "#ffa0a0",
  success: "#a6f0a5",
  warning: "#eebb04",
  link: "#4d93fc",
};

export const BORDER = {
  strong: "#ffffff",
  medium: "#616161",
  subtle: "#363636",
  accent: "#4d93fc",
  accentLight: "#002a69",
  attention: "rgba(255, 92, 92, 0.6)",
  success: "rgba(60, 193, 78, 0.6)",
  warning: "rgba(238, 187, 4, 0.6)",
  disabled: "#363636",
};

// Primitive colors (don't change with theme)
export const PRIM = {
  red400: "#ff5c5c",
  red500: "#f02d2d",
  red600: "#d50b0b",
  red700: "#570303",
  red800: "#2a0303",
  green400: "#4ce160",
  green500: "#3cc14e",
  green700: "#1b561a",
  green800: "#0c310d",
  blue400: "#4d93fc",
  blue500: "#0968f6",
  blue700: "#002a69",
  yellow400: "#ffbd14",
  neutral700: "#363636",
  neutral600: "#616161",
  neutral500: "#8f8f8f",
  neutral400: "#e0e0e0",
  neutral300: "#e5e5e5",
};

// Badge dark mode colors
export const BADGE = {
  red: { bg: "#2a0303", text: "#ff5c5c" },
  green: { bg: "#0c310d", text: "#4ce160" },
  blue: { bg: "#19133a", text: "#4d93fc" },
  yellow: { bg: "#312102", text: "#ffbd14" },
  default: { bg: "#191919", text: "#e0e0e0" },
  purple: { bg: "#20092b", text: "#836bff" },
};

// Elevation shadows (dark mode)
export const SHADOW = {
  elevation2:
    "0 8px 16px -8px rgba(0,0,0,0.3), 0 6px 6px -3px rgba(0,0,0,0.2), 0 3px 3px -1.5px rgba(0,0,0,0.15)",
  elevation3:
    "0 0 0 1px rgba(255,255,255,0.06), 0 12px 12px rgba(0,0,0,0.3), 0 6px 6px rgba(0,0,0,0.2), 0 3px 3px rgba(0,0,0,0.15)",
  elevation4:
    "0 0 0 1px rgba(255,255,255,0.06), 0 16px 16px rgba(0,0,0,0.3), 0 12px 12px rgba(0,0,0,0.2), 0 6px 6px rgba(0,0,0,0.15)",
};

// Border radius
export const RADIUS = {
  sm: 4,
  md: 8,
  lg: 12,
  xl: 16,
  full: 9999,
};
