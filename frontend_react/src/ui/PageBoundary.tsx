import { Component, type ReactNode } from "react";
import { useLocation } from "react-router-dom";

class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="page">
        <h1>This page stopped working</h1>
        <p>The rest of Aegis is still running. Reload to try this page again.</p>
        <p><button type="button" className="button" onClick={() => window.location.reload()}>Reload</button></p>
      </div>
    );
  }
}

export function PageBoundary({ children }: { children: ReactNode }) {
  return <Boundary key={useLocation().pathname}>{children}</Boundary>;
}
