import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderPage } from "./helpers";
import Alerts from "../pages/Alerts";
import { api } from "../api";

vi.mock("../api", async (orig) => ({ ...(await orig<typeof import("../api")>()), api: { get: vi.fn(), post: vi.fn(), patch: vi.fn() } }));
const get = api.get as unknown as ReturnType<typeof vi.fn>, post = api.post as unknown as ReturnType<typeof vi.fn>, patch = api.patch as unknown as ReturnType<typeof vi.fn>;
const alert1 = { id: 7, alert_type: "Model Update Anomaly", severity: "high", title: "Suspicious update", description: "desc", client: "CL-04", round_id: 3, status: "open", evidence: { z: 9 }, created_at: "2026-01-01T00:00:00Z" };
beforeEach(() => { [get, post, patch].forEach((m) => m.mockReset()); patch.mockResolvedValue({ data: {} }); post.mockResolvedValue({ data: {} });
  get.mockImplementation(async (url: string) => (url === "/alerts" ? { data: [alert1] } : { data: { ...alert1, notes: [] } })); });

describe("Alerts", () => {
  it("advances the lifecycle one step at a time", async () => {
    renderPage(<Alerts />);
    await userEvent.click(await screen.findByRole("button", { name: "Mark acknowledged" }));
    await waitFor(() => expect(patch).toHaveBeenCalledWith("/alerts/7/status", { status: "acknowledged" }));
  });
  it("does not offer a next step for resolved alerts", async () => {
    get.mockImplementation(async () => ({ data: [{ ...alert1, status: "resolved" }] }));
    renderPage(<Alerts />); await screen.findByText("#7");
    expect(screen.queryByRole("button", { name: /^Mark / })).toBeNull();
  });
  it("adds an investigation note from the details row", async () => {
    renderPage(<Alerts />);
    await userEvent.click(await screen.findByRole("button", { name: "Details" }));
    const add = (await screen.findByRole("button", { name: "Add note" })) as HTMLButtonElement;
    expect(add.disabled).toBe(true);
    await userEvent.type(screen.getByPlaceholderText("Add an investigation note"), "checked logs");
    await userEvent.click(add);
    await waitFor(() => expect(post).toHaveBeenCalledWith("/alerts/7/notes", { content: "checked logs" }));
  });
  it("opens an investigation linked to the alert", async () => {
    renderPage(<Alerts />);
    await userEvent.click(await screen.findByRole("button", { name: "Details" }));
    await userEvent.click(await screen.findByRole("button", { name: "Open investigation" }));
    await waitFor(() => expect(post).toHaveBeenCalledWith("/forensics/investigations", expect.objectContaining({ client: "CL-04", alert_ids: [7], severity: "high" })));
  });
});
