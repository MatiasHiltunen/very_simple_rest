import assert from "node:assert/strict";
import test from "node:test";
import { createSceneAnimation } from "../public/js/scene-animation.js";
import { createWebGpuBackground } from "../public/webgpu-bg.js";

function installGlobals(t, values) {
  for (const [name, value] of Object.entries(values)) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
    t.after(() => {
      if (previous) Object.defineProperty(globalThis, name, previous);
      else delete globalThis[name];
    });
  }
}

test("reduced motion redraws for scene changes and resizing, and respects pause and visibility", (t) => {
  const callbacks = new Map();
  let nextId = 0;
  installGlobals(t, {
    requestAnimationFrame(callback) {
      callbacks.set(++nextId, callback);
      return nextId;
    },
    cancelAnimationFrame(id) { callbacks.delete(id); },
  });
  function paint() {
    assert.equal(callbacks.size, 1);
    const [[id, callback]] = callbacks;
    callbacks.delete(id);
    callback(performance.now());
  }
  const canvas = {};
  const scenes = [];
  let view = { w: 333, h: 720, dpr: 1, scene: 0, reducedMotion: true, hidden: false, paused: false, compact: true };
  const animation = createSceneAnimation(canvas, view, (_frame, settings) => scenes.push(settings.scene));
  function update(patch) {
    view = { ...view, ...patch };
    animation.update(view);
  }

  paint();
  assert.equal(canvas.width, 333);
  update({ pointerX: 0.25 });
  animation.pulse(1);
  assert.equal(callbacks.size, 0);
  update({ scene: 1 });
  paint();
  update({ hidden: true });
  update({ scene: 3, w: 720, h: 333 });
  update({ paused: true, hidden: false });
  assert.equal(callbacks.size, 0);
  update({ paused: false });
  paint();
  assert.deepEqual(scenes, [0, 1, 3]);
  assert.equal(canvas.height, 333);
  update({ reducedMotion: false, compact: false });
  paint();
  assert.equal(callbacks.size, 1);
  animation.destroy();
  assert.equal(callbacks.size, 0);
});

test("worker owns the canvas once and an asynchronous failure retries 2D on a fresh element", async (t) => {
  let worker;
  const messages = [];
  class TestWorker {
    constructor() { worker = this; }
    postMessage(data, transfer) { messages.push({ data, transfer }); }
    terminate() { this.terminated = true; }
  }
  installGlobals(t, {
    window: Object.assign(new EventTarget(), {
      innerWidth: 390, innerHeight: 844, devicePixelRatio: 3,
      matchMedia: () => Object.assign(new EventTarget(), { matches: false }),
    }),
    document: Object.assign(new EventTarget(), { hidden: false }),
    navigator: {}, Worker: TestWorker, cancelAnimationFrame() {},
  });
  const surface = {};
  let transfers = 0;
  let attemptedContext;
  const fresh = { getContext(type) { attemptedContext = type; return null; }, remove() {} };
  const canvas = {
    transferControlToOffscreen() { transfers++; return surface; },
    cloneNode() { return fresh; },
    replaceWith(next) { assert.equal(next, fresh); },
  };
  let finish;
  const unavailable = new Promise((resolve) => { finish = resolve; });
  const engine = createWebGpuBackground(canvas, {
    onBackendReady(label) { if (label === "STATIC BACKGROUND") finish(); },
  });
  try {
    engine.setScene("challenges");
    await Promise.resolve();
    assert.equal(transfers, 1);
    assert.deepEqual(messages[0].transfer, [surface]);
    assert.equal(messages[0].data.view.scene, 1);
    worker.onmessage({ data: "ready" });
    engine.setPaused(true);
    assert.equal(messages.at(-1).data.view.paused, true);
    assert.equal(engine.getBackend(), "canvas2d");
    worker.onerror(new Event("error"));
    await unavailable;
    assert.equal(worker.terminated, true);
    assert.equal(attemptedContext, "2d");
    assert.equal(transfers, 1);
  } finally {
    engine.destroy();
  }
});
