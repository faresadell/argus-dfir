import * as T from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

export type Station = {
  name: string;
  color: string;
  running: boolean;
  returning: boolean;
  receiving: boolean;
  selected: boolean;
};
const positions = [
  [0, -2.55],
  [-4.4, -3.32],
  [4.4, -3.32],
  [-4.4, 3.25],
  [0, 4.15],
  [4.4, 3.25],
] as const;
export function createRoom(
  canvas: HTMLCanvasElement,
  labels: HTMLButtonElement[],
  initial: Station[],
) {
  const context = canvas.getContext("webgl2", { alpha: true, antialias: true });
  if (!context) return null;
  const renderer = new T.WebGLRenderer({
    canvas,
    context,
    alpha: true,
    antialias: true,
  });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
  const scene = new T.Scene(),
    camera = new T.OrthographicCamera(-7.5, 7.5, 4.5, -4.5, 0.1, 80);
  const theme = getComputedStyle(canvas);
  const token = (name: string) => theme.getPropertyValue(name).trim();
  const light = new T.DirectionalLight(0xfff0d6, 2.5);
  light.position.set(-4, 8, 5);
  const rim = new T.DirectionalLight(0x8f9bd6, 4);
  rim.position.set(2, 4, -5);
  scene.add(new T.HemisphereLight(0xdcf3ff, 0x423766, 1.7), light, rim);
  const paint = (color: number, metalness = 0.25) =>
    new T.MeshStandardMaterial({ color, metalness, roughness: 0.39 });
  const ceramic = paint(0xc9cdea),
    graphite = paint(0x182046),
    glass = paint(0x050816, 0.55),
    brass = paint(0xff6b35, 0.38);
  const unlit = (color: string) => new T.MeshBasicMaterial({ color });
  const path = unlit("#2a3566");
  function place(
    parent: T.Object3D,
    geo: T.BufferGeometry,
    mat: T.Material,
    x = 0,
    y = 0,
    z = 0,
  ) {
    const mesh = new T.Mesh(geo, mat);
    mesh.position.set(x, y, z);
    parent.add(mesh);
    return mesh;
  }
  function box(
    parent: T.Object3D,
    mat: T.Material,
    w: number,
    h: number,
    d: number,
    x: number,
    y: number,
    z: number,
    r = 0.08,
  ) {
    return place(parent, new RoundedBoxGeometry(w, h, d, 2, r), mat, x, y, z);
  }
  function ring(
    obj: T.Object3D,
    mat: T.Material,
    r: number,
    y: number,
    width = 0.025,
    length = Math.PI * 2,
  ) {
    const m = place(
      obj,
      new T.TorusGeometry(r, width, 6, 60, length),
      mat,
      0,
      y,
    );
    m.rotation.x = Math.PI / 2;
    return m;
  }
  const hubs = positions.map(([x, z], i) => {
    const base = new T.Group();
    base.position.set(x, 0, z);
    scene.add(base);
    const glow = unlit("#3fbf86"),
      eyes = unlit("#eceefa");
    const shell = i === 0 ? brass : ceramic;
    place(base, new T.CylinderGeometry(1.04, 1.2, 0.18, 48), graphite);
    place(base, new T.CylinderGeometry(0.94, 0.94, 0.1, 48), glass, 0, 0.13);
    ring(base, glow, 1, 0.12);
    const sweep = ring(base, eyes, 1.23, 0.11, 0.038, 1.25);
    const outline = ring(base, unlit("#ff6b35"), 1.34, 0.05, 0.02);
    const body = new T.Group();
    base.add(body);
    body.rotation.y = -x * 0.08;
    body.scale.setScalar(i === 0 ? 1.14 : 1);
    place(body, new T.CylinderGeometry(0.35, 0.45, 0.16, 12), graphite, 0, 0.3);
    box(body, shell, 0.94, 0.68, 0.64, 0, 0.67, 0, 0.2);
    box(body, graphite, 0.5, 0.28, 0.08, 0, 0.7, 0.324);
    for (let j = 0; j < 3; j++)
      box(
        body,
        glow,
        0.055,
        0.1 + j * 0.023,
        0.03,
        (j - 1) * 0.096,
        0.7,
        0.37,
        0.015,
      );
    const head = new T.Group();
    body.add(head);
    head.position.y = 1.46;
    box(head, shell, 1.46, 0.89, 0.95, 0, 0, 0, 0.25);
    box(head, glass, 1.32, 0.65, 0.43, 0, 0.01, 0.343, 0.2);
    for (const side of [-1, 1]) {
      box(head, eyes, 0.095, 0.235, 0.041, 0.24 * side, 0.055, 0.56, 0.04);
      box(head, graphite, 0.16, 0.46, 0.48, 0.71 * side, 0, 0);
      box(head, glow, 0.045, 0.23, 0.16, 0.79 * side, 0.02, 0, 0.02);
      box(
        body,
        graphite,
        0.25,
        0.55,
        0.32,
        0.55 * side,
        0.72,
        0.08,
      ).rotation.z = side * 0.27;
      box(body, shell, 0.29, 0.35, 0.42, 0.59 * side, 0.62, 0.17);
    }
    if (i === 0) box(head, glass, 0.45, 0.055, 0.19, 0, 0.445, 0);
    else {
      place(
        head,
        new T.CylinderGeometry(0.023, 0.023, 0.28, 8),
        graphite,
        -0.45,
        0.53,
      );
      place(head, new T.SphereGeometry(0.077, 12, 8), glow, -0.45, 0.69);
    }
    const start = new T.Vector3(0, 0.03, -2.55),
      end = new T.Vector3(x, 0.03, z);
    if (i)
      place(
        scene,
        new T.TubeGeometry(new T.LineCurve3(start, end), 1, 0.026, 6),
        path,
      );
    const packet = place(scene, new T.SphereGeometry(0.085, 10, 8), glow);
    return { base, head, glow, sweep, outline, packet, start, end };
  });
  let data = initial,
    rotation = 0,
    paused = false,
    frame = 0,
    last = 0,
    visible = true,
    elapsed = 0;
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  function draw() {
    const animate = visible && !paused && !motion.matches && !document.hidden;
    path.color.set(token("--border-strong"));
    brass.color.set(token("--accent"));
    camera.position.set(Math.sin(rotation) * 12, 8, Math.cos(rotation) * 12);
    camera.lookAt(0, 0.59, 0);
    camera.updateMatrixWorld();
    hubs.forEach((hub, i) => {
      const station = data[i];
      if (!station) return;
      const active = station.running;
      hub.glow.color.set(token(station.color));
      (hub.outline.material as T.MeshBasicMaterial).color.set(
        token("--accent"),
      );
      hub.outline.visible = station.selected;
      hub.sweep.visible = active;
      hub.sweep.rotation.z = elapsed * 1.8 + i;
      hub.head.rotation.y =
        rotation + (active ? Math.sin(elapsed * 1.9 + i) * 0.26 : 0);
      hub.head.position.y =
        1.46 + (active ? Math.sin(elapsed * 2.5 + i) * 0.055 : 0);
      hub.packet.visible = (station.returning || station.receiving) && i > 0;
      hub.packet.position.lerpVectors(
        station.returning ? hub.end : hub.start,
        station.returning ? hub.start : hub.end,
        0.28 + ((elapsed * 0.52 + i * 0.21) % 1) * 0.44,
      );
      const point = hub.base.position.clone();
      point.y = -0.69;
      point.project(camera);
      const button = labels[i];
      if (button) {
        button.style.left = 50 + point.x * 50 + "%";
        button.style.top = 50 - point.y * 50 + "%";
      }
    });
    renderer.render(scene, camera);
    if (animate && data.some((s) => s.running || s.returning) && !frame)
      frame = requestAnimationFrame(tick);
  }
  function tick(now: number) {
    frame = 0;
    if (now - last < 33) {
      frame = requestAnimationFrame(tick);
      return;
    }
    elapsed += Math.min(0.06, (now - last) * 0.001);
    last = now;
    draw();
  }
  const themes = new MutationObserver(draw);
  themes.observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-theme"],
  });
  const resize = new ResizeObserver(() => {
    if (canvas.clientWidth) {
      renderer.setSize(canvas.clientWidth, canvas.clientHeight, false);
      draw();
    }
  });
  resize.observe(canvas);
  const inView = new IntersectionObserver(([entry]) => {
    visible = Boolean(entry?.isIntersecting);
    draw();
  });
  inView.observe(canvas);
  motion.addEventListener("change", draw);
  document.addEventListener("visibilitychange", draw);
  draw();
  return {
    update(next: Station[], angle: number, stop: boolean) {
      data = next;
      rotation = (angle * Math.PI) / 180;
      paused = stop;
      draw();
    },
    dispose() {
      themes.disconnect();
      resize.disconnect();
      inView.disconnect();
      cancelAnimationFrame(frame);
      motion.removeEventListener("change", draw);
      document.removeEventListener("visibilitychange", draw);
      const materials = new Set<T.Material>();
      scene.traverse((obj) => {
        if (obj instanceof T.Mesh) {
          obj.geometry.dispose();
          for (const m of [obj.material].flat()) materials.add(m);
        }
      });
      materials.forEach((m) => m.dispose());
      renderer.dispose();
    },
  };
}
