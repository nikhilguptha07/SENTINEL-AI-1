import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";
import { SIMULATION_SCENARIOS } from "../src/features/simulation-lab";
import { useAudioStore } from "../src/stores/useAudioStore";
import { useMotionStore } from "../src/stores/useMotionStore";
import { STORY_TIMELINE_SPEC } from "../src/themes/motion";
import modelManifest from "../public/models/manifest.json";

describe("SENTINEL AI Master Frontend Features & Safeguards", () => {
  beforeEach(() => {
    useAudioStore.setState({ muted: true, volume: 0.45, hasUserInteracted: false });
    useMotionStore.setState({ motionPreference: "system", qualityTier: "balanced" });
  });

  it("renders the compact 6-section Landing Page at / without dev phase labels", () => {
    const html = renderToStaticMarkup(<App initialPath="/" />);

    expect(html).toContain("Turn every incident into intelligence.");
    expect(html).toContain("Explore demo");
    expect(html).toContain("How it works");
    expect(html).toContain("Launch console");
    expect(html).toContain("Hindsight Persistent Memory");
    expect(html).toContain("Continuous incident learning loop.");
    expect(html).not.toContain("DEVELOPMENT-ONLY VISUAL REVIEW SURFACE");
  });

  it("protects unauthenticated console routes and renders Auth, Response Center, and Simulation Lab cleanly", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "");
    vi.stubEnv("VITE_SUPABASE_ANON_KEY", "");
    vi.stubEnv("VITE_ENABLE_MOCK_FALLBACK", "false");
    vi.resetModules();
    try {
      const { default: IsolatedApp } = await import("../src/App");
      const { AppProviders: IsolatedAppProviders } = await import("../src/app/providers");
      const { AuthPage: IsolatedAuthPage } = await import("../src/pages/AuthPage");
      const { ResponseCenterPage: IsolatedResponseCenterPage } = await import(
        "../src/pages/ResponseCenterPage"
      );
      const { SimulationLabPage: IsolatedSimulationLabPage } = await import(
        "../src/features/simulation-lab"
      );

      // Unauthenticated access to protected console routes must not expose AppShell
      const unauthShellHtml = renderToStaticMarkup(<IsolatedApp initialPath="/simulations" />);
      expect(unauthShellHtml).toBe("");

      const authHtml = renderToStaticMarkup(
        <MemoryRouter>
          <IsolatedAppProviders>
            <IsolatedAuthPage />
          </IsolatedAppProviders>
        </MemoryRouter>,
      );
      expect(authHtml).toContain("SENTINEL Secure Gateway");
      expect(authHtml).toContain("Operator Identity Verification");

      const responseHtml = renderToStaticMarkup(
        <MemoryRouter>
          <IsolatedAppProviders>
            <IsolatedResponseCenterPage />
          </IsolatedAppProviders>
        </MemoryRouter>,
      );
      expect(responseHtml).toContain("Controlled Hybrid Incident Response");

      const simHtml = renderToStaticMarkup(
        <MemoryRouter>
          <IsolatedAppProviders>
            <IsolatedSimulationLabPage />
          </IsolatedAppProviders>
        </MemoryRouter>,
      );
      expect(simHtml).toContain("Isolated Synthetic Cybersecurity Simulation Sandbox");
      expect(simHtml).toContain("Phishing");
      expect(simHtml).toContain("Brute Force");
      expect(simHtml).toContain("Malware");
      expect(simHtml).toContain("Account Compromise");
      expect(simHtml).toContain("Data Breach");
      expect(simHtml).toContain("DDoS");
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("defines all six distinct simulation scenarios with isolated approval labels", () => {
    expect(SIMULATION_SCENARIOS).toHaveLength(6);
    for (const scenario of SIMULATION_SCENARIOS) {
      expect(scenario.approvalActionLabel.toLowerCase()).toContain("approve");
      expect(scenario.durationSec).toBeGreaterThanOrEqual(5);
    }
  });

  it("keeps cinematic audio muted by default until user toggles mute", () => {
    expect(useAudioStore.getState().muted).toBe(true);
    expect(useAudioStore.getState().hasUserInteracted).toBe(false);

    useAudioStore.getState().toggleMute();
    expect(useAudioStore.getState().muted).toBe(false);
    expect(useAudioStore.getState().hasUserInteracted).toBe(true);

    useAudioStore.getState().setVolume(0.75);
    expect(useAudioStore.getState().volume).toBe(0.75);
  });

  it("honors reduced-motion preferences and provides safe WebGL fallback in non-browser runtimes", () => {
    expect(useMotionStore.getState().canUseWebGL()).toBe(false);
    useAudioStore.getState();
    useMotionStore.getState().setMotionPreference("reduced");
    expect(useMotionStore.getState().shouldReduceMotion()).toBe(true);
  });

  it("verifies compiled Blender 4.2.9 GLB manifest and deterministic dock timing", () => {
    expect(STORY_TIMELINE_SPEC.dockDurationSec).toBeGreaterThanOrEqual(1.0);
    expect(STORY_TIMELINE_SPEC.dockDurationSec).toBeLessThanOrEqual(1.4);

    expect(modelManifest.generated).toBe(true);
    expect(modelManifest.status).toBe("compiled_blender_4_2_9");
    const keys = Object.keys(modelManifest.assets);
    expect(keys).toHaveLength(11);
    for (const relPath of Object.values(modelManifest.assets)) {
      expect(relPath).toMatch(/^\/models\/[a-z_]+\.glb$/);
    }
  });
});
