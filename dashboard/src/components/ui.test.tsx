import { render, screen } from "@testing-library/react";
import { Async, StatusBadge } from "./ui";

const q = <T,>(over: Partial<{ data: T; error: any; loading: boolean }>) => ({ data: undefined, error: undefined, loading: false, refetch: () => {}, ...over });

describe("Async", () => {
  it("shows loading, error with hint, empty and content states", () => {
    const { rerender } = render(<Async q={q<number[]>({ loading: true })}>{() => "content"}</Async>);
    expect(screen.getByLabelText("Loading")).toBeInTheDocument();
    rerender(<Async q={q<number[]>({ error: { code: "controller_unreachable", message: "down", hint: "start it", status: 0 } })}>{() => "content"}</Async>);
    expect(screen.getByRole("alert")).toHaveTextContent("controller_unreachable");
    expect(screen.getByRole("alert")).toHaveTextContent("start it");
    rerender(<Async q={q<number[]>({ data: [] })} empty={(d) => d.length === 0} emptyText="Nothing">{() => "content"}</Async>);
    expect(screen.getByRole("status")).toHaveTextContent("Nothing");
    rerender(<Async q={q<number[]>({ data: [1] })} empty={(d) => d.length === 0}>{(d) => `n=${d.length}`}</Async>);
    expect(screen.getByText("n=1")).toBeInTheDocument();
  });
});

it("renders human labels for finding statuses", () => {
  render(<StatusBadge status="needs_verification" />);
  expect(screen.getByText("needs verification")).toBeInTheDocument();
});
