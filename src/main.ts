import { createApp } from "vue";
import "./style.css";
import App from "./App.vue";
import QuickLauncher from "./components/QuickLauncher.vue";

const params = new URLSearchParams(window.location.search);
const isQuickLauncher = params.get("mode") === "quick-launcher";

createApp(isQuickLauncher ? QuickLauncher : App).mount("#app");
