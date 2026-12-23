// React has a stable cache key across panel builds. For the remaining modules,
// let Rollup group dependencies by the entries that use them after tree shaking.
// A shared vendor bucket can pull unrelated features into a cold route.
const REACT = /\/node_modules\/(react|react-dom|scheduler)\//;

export function vendorChunk(id: string): string | undefined {
  if (REACT.test(id)) return "vendor-react";
}
