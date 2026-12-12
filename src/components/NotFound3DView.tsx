import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { ArrowLeft } from 'lucide-react';

interface NotFound3DViewProps {
  requestedPath: string;
  onReturnHome: () => void;
  errorTitle?: string;
  errorMessage?: string;
  returnLabel?: string;
}

function detectSoftwareWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param));
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const size = 256;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(
      size / 2,
      size / 2,
      8,
      size / 2,
      size / 2,
      size / 2,
    );
    grad.addColorStop(0, 'rgba(21, 82, 64, 0.24)');
    grad.addColorStop(0.55, 'rgba(46, 139, 110, 0.12)');
    grad.addColorStop(1, 'rgba(255, 255, 255, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function buildDigitFourShape(): THREE.Shape {
  const s = new THREE.Shape();
  s.moveTo(0.24, -0.75);
  s.lineTo(0.54, -0.75);
  s.lineTo(0.54, -0.36);
  s.lineTo(0.75, -0.36);
  s.lineTo(0.75, -0.1);
  s.lineTo(0.54, -0.1);
  s.lineTo(0.54, 0.75);
  s.lineTo(0.2, 0.75);
  s.lineTo(-0.68, -0.14);
  s.lineTo(-0.68, -0.36);
  s.lineTo(0.24, -0.36);
  s.closePath();

  const hole = new THREE.Path();
  hole.moveTo(0.24, -0.1);
  hole.lineTo(-0.31, -0.1);
  hole.lineTo(0.24, 0.44);
  hole.closePath();
  s.holes.push(hole);
  return s;
}

function buildDigitZeroShape(): THREE.Shape {
  const s = new THREE.Shape();
  const rx = 0.56;
  const ry = 0.76;
  s.absellipse(0, 0, rx, ry, 0, Math.PI * 2, false, 0);

  const hole = new THREE.Path();
  hole.absellipse(0, 0, 0.27, 0.47, 0, Math.PI * 2, true, 0);
  s.holes.push(hole);
  return s;
}

function buildHexShieldFrameShape(outerR: number, innerR: number): THREE.Shape {
  const outer = new THREE.Shape();
  for (let i = 0; i < 6; i += 1) {
    const a = (i / 6) * Math.PI * 2 + Math.PI / 6;
    const x = Math.cos(a) * outerR;
    const y = Math.sin(a) * outerR;
    if (i === 0) outer.moveTo(x, y);
    else outer.lineTo(x, y);
  }
  outer.closePath();

  const inner = new THREE.Path();
  for (let i = 5; i >= 0; i -= 1) {
    const a = (i / 6) * Math.PI * 2 + Math.PI / 6;
    const x = Math.cos(a) * innerR;
    const y = Math.sin(a) * innerR;
    if (i === 5) inner.moveTo(x, y);
    else inner.lineTo(x, y);
  }
  inner.closePath();
  outer.holes.push(inner);
  return outer;
}

export function NotFound3DView({
  requestedPath,
  onReturnHome,
  errorTitle,
  errorMessage,
  returnLabel = 'Return to workspace',
}: NotFound3DViewProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [contextLost, setContextLost] = useState(false);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const isSoftwareGl = detectSoftwareWebGL();
    const width = container.clientWidth || window.innerWidth;
    const height = container.clientHeight || window.innerHeight;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        powerPreference: 'high-performance',
      });
    } catch {
      setContextLost(true);
      return;
    }

    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.06;
    renderer.setPixelRatio(
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2),
    );
    renderer.setSize(width, height);
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    container.appendChild(renderer.domElement);

    const handleContextLost = (e: Event) => {
      e.preventDefault();
      setContextLost(true);
    };
    const handleContextRestored = () => {
      setContextLost(false);
    };
    renderer.domElement.addEventListener('webglcontextlost', handleContextLost);
    renderer.domElement.addEventListener(
      'webglcontextrestored',
      handleContextRestored,
    );

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0xffffff);
    scene.fog = new THREE.FogExp2(0xffffff, 0.036);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTexture = pmremGenerator.fromScene(
      new RoomEnvironment(),
      0.04,
    ).texture;
    scene.environment = envTexture;
    pmremGenerator.dispose();

    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 100);
    camera.position.set(0, 0.15, 7.6);
    camera.lookAt(0, 0, 0);

    const hemiLight = new THREE.HemisphereLight(0xffffff, 0xe8f3ef, 0.9);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xffffff, 1.85);
    keyLight.position.set(4.5, 6.2, 5.4);
    keyLight.castShadow = !isSoftwareGl;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.near = 0.5;
    keyLight.shadow.camera.far = 20;
    keyLight.shadow.camera.left = -4;
    keyLight.shadow.camera.right = 4;
    keyLight.shadow.camera.top = 4;
    keyLight.shadow.camera.bottom = -4;
    keyLight.shadow.bias = -0.0005;
    keyLight.shadow.normalBias = 0.02;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0xe8f3ef, 1.0);
    rimLight.position.set(-4.8, 2.6, -4.4);
    scene.add(rimLight);

    // Sea-green frosted glass & architectural materials
    const glassMaterial = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color(0xe8f3ef),
      attenuationColor: new THREE.Color(0x1f6e58),
      attenuationDistance: 1.75,
      roughness: 0.14,
      metalness: 0.0,
      ior: 1.48,
      thickness: 1.25,
      clearcoat: 1.0,
      clearcoatRoughness: 0.08,
      transmission: isSoftwareGl ? 0 : 0.88,
      transparent: true,
      opacity: isSoftwareGl ? 0.64 : 1.0,
      depthWrite: false,
      envMapIntensity: 1.35,
    });

    const outerGlassHaloMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color(0x2e8b6e),
      attenuationColor: new THREE.Color(0x155240),
      attenuationDistance: 1.4,
      roughness: 0.2,
      metalness: 0.04,
      ior: 1.45,
      thickness: 0.75,
      clearcoat: 0.9,
      transmission: isSoftwareGl ? 0 : 0.78,
      transparent: true,
      opacity: isSoftwareGl ? 0.46 : 1.0,
      depthWrite: false,
      envMapIntensity: 1.2,
    });

    const brushedSeaGreenMat = new THREE.MeshStandardMaterial({
      color: new THREE.Color(0x1f6e58),
      roughness: 0.26,
      metalness: 0.75,
    });

    const deepCoreMat = new THREE.MeshStandardMaterial({
      color: new THREE.Color(0x155240),
      roughness: 0.38,
      metalness: 0.48,
    });

    const seaCeramicMat = new THREE.MeshStandardMaterial({
      color: new THREE.Color(0x2e8b6e),
      roughness: 0.55,
      metalness: 0.18,
    });

    const heroGroup = new THREE.Group();
    scene.add(heroGroup);

    const extrudeSettings: THREE.ExtrudeGeometryOptions = {
      depth: 0.36,
      bevelEnabled: true,
      bevelThickness: 0.07,
      bevelSize: 0.05,
      bevelSegments: 4,
      curveSegments: 24,
    };

    const fourGeo = new THREE.ExtrudeGeometry(
      buildDigitFourShape(),
      extrudeSettings,
    );
    fourGeo.center();

    const zeroGeo = new THREE.ExtrudeGeometry(
      buildDigitZeroShape(),
      extrudeSettings,
    );
    zeroGeo.center();

    const frontGlassLayer = new THREE.Group();
    const meshFourLeft = new THREE.Mesh(fourGeo, glassMaterial);
    meshFourLeft.position.set(-1.55, 0, 0.32);
    meshFourLeft.renderOrder = 3;
    const meshZero = new THREE.Mesh(zeroGeo, glassMaterial);
    meshZero.position.set(0, 0, 0.32);
    meshZero.renderOrder = 3;
    const meshFourRight = new THREE.Mesh(fourGeo, glassMaterial);
    meshFourRight.position.set(1.55, 0, 0.32);
    meshFourRight.renderOrder = 3;
    frontGlassLayer.add(meshFourLeft, meshZero, meshFourRight);
    heroGroup.add(frontGlassLayer);

    const rearGlassLayer = new THREE.Group();
    const rearFourLeft = new THREE.Mesh(fourGeo, glassMaterial);
    rearFourLeft.position.set(-1.55, 0, -0.32);
    rearFourLeft.renderOrder = 3;
    const rearZero = new THREE.Mesh(zeroGeo, glassMaterial);
    rearZero.position.set(0, 0, -0.32);
    rearZero.renderOrder = 3;
    const rearFourRight = new THREE.Mesh(fourGeo, glassMaterial);
    rearFourRight.position.set(1.55, 0, -0.32);
    rearFourRight.renderOrder = 3;
    rearGlassLayer.add(rearFourLeft, rearZero, rearFourRight);
    heroGroup.add(rearGlassLayer);

    const coreLayer = new THREE.Group();
    const coreScale = 0.78;
    const coreFourLeft = new THREE.Mesh(fourGeo, deepCoreMat);
    coreFourLeft.scale.set(coreScale, coreScale, 0.56);
    coreFourLeft.position.set(-1.55, 0, 0);
    coreFourLeft.castShadow = !isSoftwareGl;
    const coreZero = new THREE.Mesh(zeroGeo, brushedSeaGreenMat);
    coreZero.scale.set(coreScale, coreScale, 0.56);
    coreZero.position.set(0, 0, 0);
    coreZero.castShadow = !isSoftwareGl;
    const coreFourRight = new THREE.Mesh(fourGeo, deepCoreMat);
    coreFourRight.scale.set(coreScale, coreScale, 0.56);
    coreFourRight.position.set(1.55, 0, 0);
    coreFourRight.castShadow = !isSoftwareGl;
    coreLayer.add(coreFourLeft, coreZero, coreFourRight);
    heroGroup.add(coreLayer);

    const shieldFrameLayer = new THREE.Group();
    const hexGlassGeo = new THREE.ExtrudeGeometry(
      buildHexShieldFrameShape(2.86, 2.38),
      {
        depth: 0.18,
        bevelEnabled: true,
        bevelThickness: 0.04,
        bevelSize: 0.04,
        bevelSegments: 3,
      },
    );
    hexGlassGeo.center();
    const hexGlassMesh = new THREE.Mesh(hexGlassGeo, outerGlassHaloMat);
    hexGlassMesh.renderOrder = 2;

    const hexMetalGeo = new THREE.ExtrudeGeometry(
      buildHexShieldFrameShape(2.97, 2.87),
      {
        depth: 0.12,
        bevelEnabled: true,
        bevelThickness: 0.02,
        bevelSize: 0.02,
        bevelSegments: 2,
      },
    );
    hexMetalGeo.center();
    const hexMetalMesh = new THREE.Mesh(hexMetalGeo, brushedSeaGreenMat);
    hexMetalMesh.castShadow = !isSoftwareGl;

    shieldFrameLayer.add(hexGlassMesh, hexMetalMesh);
    heroGroup.add(shieldFrameLayer);

    const pinGeo = new THREE.CylinderGeometry(0.06, 0.06, 0.28, 16);
    pinGeo.rotateX(Math.PI / 2);
    const pinCount = 6;
    const pinsInstanced = new THREE.InstancedMesh(
      pinGeo,
      seaCeramicMat,
      pinCount,
    );
    const dummy = new THREE.Object3D();
    for (let i = 0; i < pinCount; i += 1) {
      const a = (i / pinCount) * Math.PI * 2 + Math.PI / 6;
      dummy.position.set(Math.cos(a) * 2.62, Math.sin(a) * 2.62, 0);
      dummy.updateMatrix();
      pinsInstanced.setMatrixAt(i, dummy.matrix);
    }
    pinsInstanced.instanceMatrix.needsUpdate = true;
    pinsInstanced.computeBoundingSphere();
    shieldFrameLayer.add(pinsInstanced);

    const innerDiscGeo = new THREE.CylinderGeometry(1.72, 1.72, 0.08, 6);
    innerDiscGeo.rotateX(Math.PI / 2);
    const innerDiscMesh = new THREE.Mesh(innerDiscGeo, outerGlassHaloMat);
    innerDiscMesh.position.z = -0.78;
    innerDiscMesh.renderOrder = 1;
    heroGroup.add(innerDiscMesh);

    const shadowTex = createContactShadowTexture();
    const shadowPlaneGeo = new THREE.PlaneGeometry(7.2, 4.2);
    const shadowPlaneMat = new THREE.MeshBasicMaterial({
      map: shadowTex,
      transparent: true,
      depthWrite: false,
      opacity: 0.65,
    });
    const shadowPlane = new THREE.Mesh(shadowPlaneGeo, shadowPlaneMat);
    shadowPlane.rotation.x = -Math.PI / 2;
    shadowPlane.position.y = -2.25;
    scene.add(shadowPlane);

    const reducedMotion = window.matchMedia(
      '(prefers-reduced-motion: reduce)',
    ).matches;
    const clock = new THREE.Clock();
    let frameId = 0;
    let disposed = false;

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const delta = Math.min(clock.getDelta(), 0.1);
      const elapsed = clock.getElapsedTime();
      if (!reducedMotion) {
        heroGroup.rotation.y += delta * 0.52;
        heroGroup.rotation.x = Math.sin(elapsed * 0.55) * 0.07;
        heroGroup.position.y = Math.sin(elapsed * 1.1) * 0.08;
        shieldFrameLayer.rotation.z = elapsed * 0.14;
      } else {
        heroGroup.rotation.y = 0.28;
      }
      renderer.render(scene, camera);
      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    }

    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };

    window.addEventListener('resize', handleResize);
    if (isSoftwareGl) {
      renderer.render(scene, camera);
      afterDraw(tick);
    } else {
      renderer.compile(scene, camera);
      frameId = requestAnimationFrame(tick);
    }

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      window.removeEventListener('resize', handleResize);
      renderer.domElement.removeEventListener(
        'webglcontextlost',
        handleContextLost,
      );
      renderer.domElement.removeEventListener(
        'webglcontextrestored',
        handleContextRestored,
      );
      fourGeo.dispose();
      zeroGeo.dispose();
      hexGlassGeo.dispose();
      hexMetalGeo.dispose();
      innerDiscGeo.dispose();
      pinGeo.dispose();
      shadowPlaneGeo.dispose();
      glassMaterial.dispose();
      outerGlassHaloMat.dispose();
      brushedSeaGreenMat.dispose();
      deepCoreMat.dispose();
      seaCeramicMat.dispose();
      shadowPlaneMat.dispose();
      shadowTex.dispose();
      envTexture.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  const badgeLabel = errorTitle || '404 Route Not Found';
  const detailText = errorMessage || requestedPath;

  return (
    <div className="relative h-screen w-screen overflow-hidden bg-[#FFFFFF] text-[var(--text-primary)]">
      <div ref={mountRef} className="absolute inset-0 h-full w-full" />

      {contextLost && (
        <div className="absolute inset-0 flex items-center justify-center bg-[#FFFFFF] p-6">
          <div className="max-w-md rounded-2xl border border-[#D1DDD8] bg-white/95 p-8 text-center shadow-lg">
            <p className="font-display text-5xl font-bold text-[#155240]">
              404
            </p>
            <p className="mt-2 text-sm font-medium text-[#25251F]">
              {badgeLabel}
            </p>
            <p className="mt-2 text-xs text-[var(--text-secondary)]">
              {detailText}
            </p>
          </div>
        </div>
      )}

      <header className="pointer-events-none absolute top-0 right-0 left-0 z-10 flex items-center justify-between gap-4 p-5 sm:p-7">
        <div
          className="pointer-events-auto rounded-xl border border-[#D1DDD8] px-4 py-2.5"
          style={{
            background:
              'linear-gradient(180deg, rgba(255,255,255,0.94) 0%, rgba(232,243,239,0.88) 100%)',
            boxShadow:
              '0 8px 24px rgba(21, 82, 64, 0.08), inset 0 1px 0 rgba(255,255,255,0.95)',
          }}
        >
          <div className="flex items-center gap-2.5 text-xs">
            <span className="font-display font-bold tracking-tight text-[#25251F]">
              HACKERA
            </span>
            <span className="text-[#848A82]" aria-hidden="true">
              ·
            </span>
            <span className="font-medium text-[#1F6E58]">{badgeLabel}</span>
          </div>
          <p className="mt-0.5 max-w-sm truncate font-mono text-[11px] text-[#5B615A]">
            {detailText}
          </p>
        </div>

        <button
          type="button"
          onClick={onReturnHome}
          className="pointer-events-auto glass-btn-webgl inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-xs font-medium whitespace-nowrap cursor-pointer"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{returnLabel}</span>
        </button>
      </header>
    </div>
  );
}
