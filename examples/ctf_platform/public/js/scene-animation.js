// The same clock and frame budget drive WebGPU, Canvas 2D, and the canvas worker.
const COMPACT_FRAME_MS = 1000 / 20;
const SCENE_TRANSITION_SECONDS = 0.42;

export function createSceneAnimation(canvas, initialView, draw) {
  let view = initialView;
  const frame = {
    elapsed: 0, mouseX: 0, mouseY: 0, pulse: 0,
    previousScene: view.scene, blend: 1,
  };
  let lastFrame = performance.now();
  let frameId = 0;
  let timer = 0;
  let stopped = false;

  function queueFrame() {
    if (!frameId && !stopped && !view.hidden && !view.paused) {
      frameId = requestAnimationFrame(paint);
    }
  }

  function cancelFrame() {
    clearTimeout(timer);
    cancelAnimationFrame(frameId);
    frameId = 0;
  }

  function redraw() {
    clearTimeout(timer);
    queueFrame();
  }

  function paint(now) {
    frameId = 0;
    if (stopped || view.hidden || view.paused) return;
    const started = performance.now();
    const dt = Math.max(0, Math.min(0.1, (now - lastFrame) / 1000));
    lastFrame = now;
    if (view.reducedMotion) {
      frame.blend = 1;
      frame.pulse = 0;
    } else {
      frame.elapsed += dt;
      frame.mouseX += (view.pointerX - frame.mouseX) * Math.min(1, dt * 4.5);
      frame.mouseY += (view.pointerY - frame.mouseY) * Math.min(1, dt * 4.5);
      frame.blend = Math.min(1, frame.blend + dt / SCENE_TRANSITION_SECONDS);
      frame.pulse = Math.max(0, frame.pulse - dt * 0.95);
    }

    if (canvas.width !== view.w) canvas.width = view.w;
    if (canvas.height !== view.h) canvas.height = view.h;
    draw(frame, view);
    if (stopped || view.reducedMotion || view.paused || view.hidden) return;
    if (view.compact) {
      const drawMs = performance.now() - started;
      timer = setTimeout(queueFrame, Math.max(COMPACT_FRAME_MS - drawMs, drawMs * 2));
    } else {
      queueFrame();
    }
  }

  queueFrame();
  return {
    update(next) {
      const previous = view;
      view = next;
      const sceneChanged = next.scene !== previous.scene;
      if (sceneChanged) {
        frame.previousScene = previous.scene;
        frame.blend = 0;
      }
      const motionChanged = previous.hidden !== next.hidden || previous.paused !== next.paused
        || previous.reducedMotion !== next.reducedMotion;
      if (motionChanged) {
        cancelFrame();
        lastFrame = performance.now();
      }
      if (motionChanged || sceneChanged || previous.w !== next.w || previous.h !== next.h
        || previous.dpr !== next.dpr || previous.compact !== next.compact) redraw();
    },
    pulse(amount) {
      if (view.reducedMotion) return;
      frame.pulse = Math.max(frame.pulse, amount);
      redraw();
    },
    destroy() {
      stopped = true;
      cancelFrame();
    },
  };
}
