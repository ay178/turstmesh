import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderPage } from "./helpers";
import Clients from "../pages/Clients";
import { api } from "../api";

vi.mock("../api", async (orig) => ({ ...(await orig<typeof import("../api")>()), api: { get: vi.fn(), post: vi.fn() } }));
const get = api.get as unknown as ReturnType<typeof vi.fn>, post = api.post as unknown as ReturnType<typeof vi.fn>;
const mk = (code: string, status: string, level: string) => ({ id: 1, client_code: code, name: `Node ${code}`, status, trust_score: 90, risk_score: 10, risk_level: level, last_seen: "2026-01-01T00:00:00Z" });
beforeEach(() => { get.mockReset(); post.mockReset(); post.mockResolvedValue({ data: {} });
  get.mockResolvedValue({ data: [mk("CL-01", "active", "low"), mk("CL-04", "quarantined", "high")] }); });

describe("Clients", () => {
  it("lists clients and offers Quarantine for active, Restore for quarantined", async () => {
    renderPage(<Clients />);
    expect(await screen.findByText("CL-01")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Quarantine" })).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: "Restore" })).toHaveLength(1);
  });
  it("requires a reason before quarantine can be confirmed, then calls the API with confirm=true", async () => {
    renderPage(<Clients />); await screen.findByText("CL-01");
    await userEvent.click(screen.getByRole("button", { name: "Quarantine" }));
    const confirmBtn = screen.getByRole("button", { name: "Confirm quarantine" }) as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);
    await userEvent.type(screen.getByPlaceholderText(/Reason/), "odd updates");
    expect(confirmBtn.disabled).toBe(false);
    await userEvent.click(confirmBtn);
    await waitFor(() => expect(post).toHaveBeenCalledWith("/clients/CL-01/quarantine", { reason: "odd updates", confirm: true }));
  });
  it("restores a quarantined client", async () => {
    renderPage(<Clients />); await screen.findByText("CL-04");
    await userEvent.click(screen.getByRole("button", { name: "Restore" }));
    await waitFor(() => expect(post).toHaveBeenCalledWith("/clients/CL-04/restore"));
  });
  it("passes the search text to the API", async () => {
    renderPage(<Clients />); await screen.findByText("CL-01");
    await userEvent.type(screen.getByPlaceholderText("Search client ID"), "04");
    await waitFor(() => expect(get).toHaveBeenCalledWith("/clients", { params: { search: "04", risk_level: undefined } }));
  });
  it("shows an error state when the API fails", async () => {
    get.mockRejectedValue({ response: { data: { detail: "boom" } } });
    renderPage(<Clients />);
    expect(await screen.findByText("boom")).toBeTruthy();
  });
});
