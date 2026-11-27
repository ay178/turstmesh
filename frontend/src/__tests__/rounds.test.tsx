import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderPage } from "./helpers";
import Rounds from "../pages/Rounds";
import { api } from "../api";

vi.mock("../api", async (orig) => ({ ...(await orig<typeof import("../api")>()), api: { get: vi.fn(), post: vi.fn() } }));
const get = api.get as unknown as ReturnType<typeof vi.fn>, post = api.post as unknown as ReturnType<typeof vi.fn>;
const status = (state: string, done = 2) => ({ runner: { state, target_rounds: 10, rounds_done: done, error: null }, current_round: done, global_accuracy: 0.8, global_loss: 0.4 });
const serve = (state: string) => get.mockImplementation(async (url: string) => ({ data: url === "/rounds" ? [] : status(state) }));
beforeEach(() => { get.mockReset(); post.mockReset(); post.mockResolvedValue({ data: {} }); });

describe("Simulation controls", () => {
  it("while running: shows Pause/Stop and disables Run, Step and Reset", async () => {
    serve("running"); renderPage(<Rounds />);
    await screen.findByRole("button", { name: /Pause/ });
    expect((screen.getByRole("button", { name: /Run/ }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: /Step 1 round/ }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: /Reset/ }) as HTMLButtonElement).disabled).toBe(true);
    await userEvent.click(screen.getByRole("button", { name: /Pause/ }));
    await waitFor(() => expect(post).toHaveBeenCalledWith("/simulation/pause"));
  });
  it("while paused: shows Resume and Stop", async () => {
    serve("paused"); renderPage(<Rounds />);
    await userEvent.click(await screen.findByRole("button", { name: /Resume/ }));
    await waitFor(() => expect(post).toHaveBeenCalledWith("/simulation/resume"));
    await userEvent.click(screen.getByRole("button", { name: /Stop/ }));
    await waitFor(() => expect(post).toHaveBeenCalledWith("/simulation/stop"));
  });
  it("when idle: Run starts a simulation with the chosen settings", async () => {
    serve("idle"); renderPage(<Rounds />);
    const run = await screen.findByRole("button", { name: /Run$/ });
    await userEvent.click(run);
    await waitFor(() => expect(post).toHaveBeenCalledWith("/simulation/start", expect.objectContaining({ rounds: 10, attack: "scale", malicious_enabled: true, background: false })));
  });
  it("shows the API error when starting fails", async () => {
    serve("idle"); post.mockRejectedValue({ response: { data: { detail: "A background simulation is active; stop it first" } } });
    renderPage(<Rounds />); await userEvent.click(await screen.findByRole("button", { name: /Run$/ }));
    expect(await screen.findByText(/stop it first/)).toBeTruthy();
  });
});
