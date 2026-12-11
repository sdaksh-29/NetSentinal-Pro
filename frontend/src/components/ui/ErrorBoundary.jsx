import { Component } from 'react';

/** Catches render errors in a subtree (e.g. WebGL context failures in the 3D scene). */
export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    if (this.props.onError) this.props.onError(error, info);
  }

  render() {
    if (this.state.error) {
      return typeof this.props.fallback === 'function' ? this.props.fallback(this.state.error, () => this.setState({ error: null })) : this.props.fallback;
    }
    return this.props.children;
  }
}
