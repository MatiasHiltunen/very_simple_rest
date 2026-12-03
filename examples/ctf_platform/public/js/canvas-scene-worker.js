import { createCanvasScene } from "./canvas-scene.js";
import { createSceneAnimation } from "./scene-animation.js";

let animation;
self.onmessage = ({ data }) => {
  switch (data.type) {
    case "init": {
      if (typeof self.requestAnimationFrame !== "function" || typeof self.cancelAnimationFrame !== "function") {
        self.postMessage("unavailable");
        return;
      }
      const draw = createCanvasScene(data.canvas);
      animation = createSceneAnimation(data.canvas, data.view, draw);
      data.canvas.addEventListener("contextlost", () => {
        animation.destroy();
        self.postMessage("unavailable");
      }, { once: true });
      self.postMessage("ready");
      break;
    }
    case "view":
      animation?.update(data.view);
      break;
    case "pulse":
      animation?.pulse(data.amount);
      break;
  }
};
