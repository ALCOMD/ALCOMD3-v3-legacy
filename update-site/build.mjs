import { copyFile, mkdir, readFile } from "node:fs/promises";

const config = JSON.parse(
    await readFile(new URL("../alcomd3.config.json", import.meta.url), "utf8"),
);
const manifest = new URL("./manifest.json", import.meta.url);
const output = new URL("./dist/", import.meta.url);
const paths = [
    "/api/gui/tauri-updater.json",
    "/api/gui/tauri-updater-beta.json",
    config.updaterApi.stablePath,
    config.updaterApi.betaPath,
];

for (const path of paths) {
    const destination = new URL(path.slice(1), output);
    await mkdir(new URL("./", destination), { recursive: true });
    await copyFile(manifest, destination);
}
