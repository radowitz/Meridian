// antd 5 on React 19 (antd's documented compatibility step, as in
// @ant-design/v5-patch-for-react-19): React 19 removed ReactDOM.render, which
// antd's wave effect and its static popups use; give antd createRoot instead.
// Imported from antd's own module, not the "antd" index: the index would pull
// every antd component into the first-paint chunk (web/chunks.ts).
import { unstableSetRender } from "antd/es/config-provider/UnstableContext";
import { createRoot, type Root } from "react-dom/client";

unstableSetRender((node, container) => {
  const host = container as Element & { _reactRoot?: Root };
  host._reactRoot ??= createRoot(host);
  const root = host._reactRoot;
  root.render(node);
  return () =>
    new Promise<void>((resolve) => {
      setTimeout(() => {
        root.unmount();
        resolve();
      }, 0);
    });
});
