import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderPage } from "./helpers";
import Login from "../pages/Login";
import { api } from "../api";

vi.mock("../api", async (orig) => ({ ...(await orig<typeof import("../api")>()), api: { get: vi.fn(), post: vi.fn() } }));
const post = api.post as unknown as ReturnType<typeof vi.fn>;
beforeEach(() => { post.mockReset(); });

describe("Login", () => {
  it("signs in and stores the token", async () => {
    post.mockResolvedValue({ data: { access_token: "tok123" } });
    renderPage(<Login />);
    await userEvent.type(screen.getByPlaceholderText("Username"), "admin");
    await userEvent.type(screen.getByPlaceholderText(/Password/), "password123");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(localStorage.getItem("tm_token")).toBe("tok123"));
    expect(post).toHaveBeenCalledWith("/auth/login", { username: "admin", password: "password123" });
  });
  it("shows the server error and stores nothing on failure", async () => {
    post.mockImplementation(() => Promise.reject({ response: { data: { detail: "Bad credentials" } } }));
    renderPage(<Login />);
    await userEvent.type(screen.getByPlaceholderText("Username"), "admin");
    await userEvent.type(screen.getByPlaceholderText(/Password/), "wrongpass1");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByText("Bad credentials");
    expect(localStorage.getItem("tm_token")).toBeNull();
  });
});
