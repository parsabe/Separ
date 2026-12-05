import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { StatusBadge } from "./StatusBadge";

describe("StatusBadge", () => {
  it.each(["allow", "hold", "block"] as const)("labels %s with text and a visible icon", decision => {
    const { container } = render(<StatusBadge decision={decision} />);
    expect(screen.getByRole("status")).toHaveTextContent(decision.toUpperCase());
    expect(container.querySelector("svg")).toBeInTheDocument();
  });
});
