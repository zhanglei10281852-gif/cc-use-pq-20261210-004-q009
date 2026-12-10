import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../src/case/input.js';
import { encodeFrame } from '../src/wire/frame.js';
import { runSimulator } from './bundle.js';

const mainSource = fileURLToPath(new URL('./side_main.c', import.meta.url));
const guardSource = fileURLToPath(new URL('./side_guard.c', import.meta.url));

export const DUAL_DEVICE_ID = 'pilot-charger-009';
export const DUAL_EPISODE_ID = 'maintenance-009';

export const MAIN_POLICY = Object.freeze({ lookbackTicks: 2000, recoveryTicks: 1000, minSamples: 2 });
export const GUARD_V1_POLICY = Object.freeze({ lookbackTicks: 2000, recoveryTicks: 12000, minSamples: 2 });
export const GUARD_V2_POLICY = Object.freeze({ lookbackTicks: 2000, recoveryTicks: 1000, minSamples: 2 });

export async function compileSimulator(source, output, extraFlags = []) {
  await mkdir(join(output, '..'), { recursive: true });
  execFileSync('/usr/bin/gcc-12', [
    '-std=c11', '-Wall', '-Wextra', '-Werror', '-O0',
    '-fPIE', '-pie', '-Wl,--build-id=sha1', ...extraFlags,
    source, '-o', output,
  ], { timeout: 10000 });
  const notes = execFileSync('/usr/bin/readelf', ['-n', output], { encoding: 'utf8', timeout: 5000 });
  const buildId = /Build ID: ([a-f0-9]+)/.exec(notes)?.[1];
  if (!buildId) {
    throw new Error('未从独立工具获得模拟映像的 build-id');
  }
  return { executable: output, buildId };
}

// Build the two benign sides. The guard side is compiled twice so the
// maintenance scenario can swap process/image between adjacent incidents.
export async function buildDualControllers(directory) {
  await mkdir(directory, { recursive: true });
  const main = await compileSimulator(mainSource, join(directory, 'main.elf'));
  const guardV1 = await compileSimulator(guardSource, join(directory, 'guard-v1.elf'));
  const guardV2 = await compileSimulator(guardSource, join(directory, 'guard-v2.elf'),
    ['-DGUARD_REVISION=2']);
  return { main, guardV1, guardV2 };
}

export function runSide(controller) {
  return runSimulator(controller.executable);
}

// Write one capture package for a single side session/process. Every side
// owns its manifest, capture and image; nothing here is shared across sides.
export async function writeSideBundle(directory, controller, events, overrides = {}) {
  await mkdir(directory, { recursive: true });
  const imageFile = overrides.imageFile ?? 'controller.elf';
  const image = await readFile(controller.executable);
  const trace = Buffer.concat(events.map(encodeFrame));
  const manifest = {
    schema: 1,
    caseId: overrides.caseId ?? 'side-case',
    station: overrides.station ?? DUAL_DEVICE_ID,
    session: {
      pid: events[0]?.pid ?? 1,
      boot: overrides.boot ?? 'boot-01',
      tickHz: overrides.tickHz ?? 1000,
    },
    capture: {
      file: 'capture.bin',
      sha256: digest(trace),
      first: overrides.first ?? 1,
      last: overrides.last ?? events.at(-1)?.sequence ?? 1,
    },
    images: [{
      slot: 1,
      name: overrides.imageName ?? 'controller',
      file: imageFile,
      sha256: digest(image),
      buildId: controller.buildId,
    }],
    policy: overrides.policy ?? MAIN_POLICY,
  };
  await writeFile(join(directory, imageFile), image);
  await writeFile(join(directory, 'capture.bin'), trace);
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

// Assemble the standard dual-side scenario under base: four bundles plus the
// event objects needed by callers that want to mutate a capture.
export async function writeDualBundles(base, controllers, runs) {
  const bundles = join(base, 'bundles');
  const [mainRun, guardV1Run, guardV2Run] = runs;
  const mainEvents = mainRun.events;
  const guardV1Events = guardV1Run.events;
  const guardV2Events = guardV2Run.events;
  const partialEvents = guardV1Events.filter(({ sequence }) => sequence !== 3);
  const slotMismatchEvents = guardV1Events.map((event) =>
    event.kind === 'map' ? { ...event, slot: 2 } : event);

  const manifests = {
    main: await writeSideBundle(join(bundles, 'main'), controllers.main, mainEvents, {
      caseId: 'dev009-main', boot: 'main-boot-01', imageFile: 'main.elf',
      imageName: 'main-controller', policy: MAIN_POLICY,
    }),
    guard1: await writeSideBundle(join(bundles, 'guard-b1'), controllers.guardV1, guardV1Events, {
      caseId: 'dev009-guard-b1', boot: 'guard-boot-v1', imageFile: 'guard-v1.elf',
      imageName: 'guard-controller-v1', policy: GUARD_V1_POLICY,
    }),
    guard2: await writeSideBundle(join(bundles, 'guard-b2'), controllers.guardV2, guardV2Events, {
      caseId: 'dev009-guard-b2', boot: 'guard-boot-v2', imageFile: 'guard-v2.elf',
      imageName: 'guard-controller-v2', policy: GUARD_V2_POLICY,
    }),
    partial: await writeSideBundle(join(bundles, 'guard-partial'), controllers.guardV1, partialEvents, {
      caseId: 'dev009-guard-partial', boot: 'guard-boot-v1', imageFile: 'guard-v1.elf',
      imageName: 'guard-controller-v1', policy: GUARD_V1_POLICY,
    }),
    slotMismatch: await writeSideBundle(join(bundles, 'guard-slot'), controllers.guardV1, slotMismatchEvents, {
      caseId: 'dev009-guard-slot', boot: 'guard-boot-v1', imageFile: 'guard-v1.elf',
      imageName: 'guard-controller-v1', policy: GUARD_V1_POLICY,
    }),
  };
  return {
    directories: {
      main: join(bundles, 'main'),
      guard1: join(bundles, 'guard-b1'),
      guard2: join(bundles, 'guard-b2'),
      partial: join(bundles, 'guard-partial'),
      slotMismatch: join(bundles, 'guard-slot'),
    },
    events: { main: mainEvents, guard1: guardV1Events, guard2: guardV2Events, partial: partialEvents, slotMismatch: slotMismatchEvents },
    manifests,
  };
}
