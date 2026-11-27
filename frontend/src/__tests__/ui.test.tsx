import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Badge, pivot } from "../ui";

describe("Badge", () => {
  it("shows the risk level text", () => { render(<Badge level="critical" />); expect(screen.getByText("critical")).toBeTruthy(); });
});
describe("pivot", () => {
  it("groups per-client values by round and lists clients sorted", () => {
    const r = pivot([{ round: 2, client: "B", v: 4 }, { round: 1, client: "A", v: 1 }, { round: 1, client: "B", v: 2 }, { round: 2, client: "A", v: 3 }], "v");
    expect(r.clients).toEqual(["A", "B"]);
    expect(r.data).toEqual([{ round: 1, A: 1, B: 2 }, { round: 2, A: 3, B: 4 }]);
  });
});
