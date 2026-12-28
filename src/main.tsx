import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";

// 首帧前同步应用已保存主题，避免浅色用户启动闪深色
try {
  if (window.localStorage.getItem("apps-assistant-theme") === "light") {
    document.documentElement.setAttribute("data-theme", "light");
  }
} catch {
  // 存储不可用时用默认深色
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
