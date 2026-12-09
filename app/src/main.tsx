import { render } from "preact";
import "./styles/tokens.css";
import "./styles/proxy.css";
import "./styles/window.css";
import "./theme";
import { App } from "./App";
import { useLocalTime } from "./proxy/Pages";
import { inTauri } from "./api";

// macOS draws the traffic lights over the sidebar; Windows and Linux keep their native title bar.
document.documentElement.classList.add(/Mac/.test(navigator.userAgent) ? "os-mac" : "os-other");
// The app shows times in this computer's zone (the browser preview keeps the sample's IST).
if (inTauri) useLocalTime();

render(<App />, document.getElementById("root")!);
