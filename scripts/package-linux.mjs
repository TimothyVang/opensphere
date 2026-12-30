import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const VERSION = pkg.version;

function run(bin, args, cwd = ROOT) {
  console.log(`[package:linux] $ ${bin} ${args.join(" ")}`);
  execFileSync(bin, args, { cwd, stdio: "inherit" });
}

/** Write a POSIX USTAR tar archive buffer in memory with deterministic 0/0 root ownership and Unix permissions. */
function buildPosixTarGz(entries) {
  const blocks = [];
  for (const entry of entries) {
    const name = entry.path.replace(/^\/+/, "");
    const isDir = entry.type === "dir";
    const tarName = isDir && !name.endsWith("/") ? `${name}/` : name;
    const data = isDir ? Buffer.alloc(0) : Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, "utf8");
    const hdr = Buffer.alloc(512, 0);

    const writeStr = (str, off, max) => hdr.write(str.slice(0, max), off, "utf8");
    const writeOct = (val, off, len) => {
      const oct = val.toString(8).padStart(len - 1, "0");
      hdr.write(oct, off, "ascii");
      hdr[off + len - 1] = 0;
    };

    writeStr(tarName, 0, 100);
    writeOct(entry.mode ?? (isDir ? 0o755 : 0o644), 100, 8);
    writeOct(0, 108, 8);
    writeOct(0, 116, 8);
    writeOct(data.length, 124, 12);
    writeOct(1734652800, 136, 12);
    hdr.fill(0x20, 148, 156);
    hdr[156] = isDir ? 0x35 : 0x30; // '5' dir, '0' file
    writeStr("ustar", 257, 6);
    hdr.write("00", 263, "ascii");
    writeStr("root", 265, 32);
    writeStr("root", 297, 32);

    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    const chk = sum.toString(8).padStart(6, "0");
    hdr.write(chk, 148, "ascii");
    hdr[154] = 0;
    hdr[155] = 0x20;

    blocks.push(hdr);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem, 0));
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks), { level: 9 });
}

/** Build an RFC-compliant Debian `.deb` (`ar` archive: `debian-binary` + `control.tar.gz` + `data.tar.gz`). */
function buildDebPackage({ outFile, pkgName, debArch, description, installedBytes, postinst, files }) {
  const md5Lines = files
    .filter((f) => f.type !== "dir")
    .map((f) => {
      const buf = Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data, "utf8");
      const md5 = crypto.createHash("md5").update(buf).digest("hex");
      return `${md5}  ${f.path.replace(/^\/+/, "")}`;
    })
    .join("\n") + "\n";

  const controlText = [
    `Package: ${pkgName}`,
    `Version: ${VERSION}`,
    `Section: admin`,
    `Priority: optional`,
    `Architecture: ${debArch}`,
    `Installed-Size: ${Math.max(1, Math.ceil(installedBytes / 1024))}`,
    `Maintainer: OpenSphere Maintainers <maintainers@opensphere.io>`,
    `Homepage: https://github.com/TimothyVang/opensphere`,
    `Description: ${description}`,
    "",
  ].join("\n");

  const controlEntries = [
    { path: "control", mode: 0o644, data: controlText },
    { path: "md5sums", mode: 0o644, data: md5Lines },
  ];
  if (postinst) {
    controlEntries.push({ path: "postinst", mode: 0o755, data: postinst.replace(/\r\n/g, "\n") });
  }

  const controlTarGz = buildPosixTarGz(controlEntries);
  const dataTarGz = buildPosixTarGz(files);
  const debianBinary = Buffer.from("2.0\n", "ascii");

  const arMember = (name, buf) => {
    const hdr = Buffer.alloc(60, 0x20);
    hdr.write(name, 0, "ascii");
    hdr.write("1734652800", 16, "ascii");
    hdr.write("0", 28, "ascii");
    hdr.write("0", 34, "ascii");
    hdr.write("100644", 40, "ascii");
    hdr.write(String(buf.length), 48, "ascii");
    hdr[58] = 0x60;
    hdr[59] = 0x0a;
    const pad = buf.length % 2 === 1 ? Buffer.from("\n", "ascii") : Buffer.alloc(0);
    return Buffer.concat([hdr, buf, pad]);
  };

  const debBuf = Buffer.concat([
    Buffer.from("!<arch>\n", "ascii"),
    arMember("debian-binary", debianBinary),
    arMember("control.tar.gz", controlTarGz),
    arMember("data.tar.gz", dataTarGz),
  ]);
  fs.writeFileSync(outFile, debBuf);
  const sha = crypto.createHash("sha256").update(debBuf).digest("hex");
  console.log(`[package:linux] wrote ${path.relative(ROOT, outFile)} (${(debBuf.length / (1024 * 1024)).toFixed(2)} MiB, sha256=${sha.slice(0, 16)}…)`);
  return { file: path.basename(outFile), bytes: debBuf.length, sha256: sha };
}

const requestedTargets = process.argv.includes("--amd64-only")
  ? [{ bunTarget: "bun-linux-x64", archDir: "amd64", debArch: "amd64" }]
  : [
      { bunTarget: "bun-linux-x64", archDir: "amd64", debArch: "amd64" },
      { bunTarget: "bun-linux-arm64", archDir: "arm64", debArch: "arm64" },
    ];

const bunBin = process.platform === "win32" ? "bun.exe" : "bun";

run(process.execPath, ["node_modules/vite/bin/vite.js", "build", "apps/web"]);
run(process.execPath, ["scripts/embed-vfs.mjs"]);

const checksums = [];
try {
  const systemdDir = path.join(ROOT, "packaging/linux/systemd");
  const serverUnit = fs.readFileSync(path.join(systemdDir, "opensphere-server.service"), "utf8").replace(/\r\n/g, "\n");
  const hostdUnit = fs.readFileSync(path.join(systemdDir, "opensphere-hostd.service"), "utf8").replace(/\r\n/g, "\n");
  const dcuiUnit = fs.readFileSync(path.join(systemdDir, "opensphere-dcui.service"), "utf8").replace(/\r\n/g, "\n");
  const postinstServer = fs.readFileSync(path.join(ROOT, "packaging/linux/postinst-server.sh"), "utf8").replace(/\r\n/g, "\n");

  for (const t of requestedTargets) {
    const outDir = path.join(ROOT, "dist/linux", t.archDir);
    fs.mkdirSync(outDir, { recursive: true });

    const srvBin = path.join(outDir, "opensphere-server");
    const hostdBin = path.join(outDir, "opensphere-hostd");
    const dcuiBin = path.join(outDir, "opensphere-dcui");

    const compileFlags = ["build", "--compile", "--format=esm"];
    run(bunBin, [...compileFlags, `--target=${t.bunTarget}`, "scripts/bin-server.ts", "--outfile", srvBin]);
    run(bunBin, [...compileFlags, `--target=${t.bunTarget}`, "scripts/bin-hostd.ts", "--outfile", hostdBin]);
    run(bunBin, [...compileFlags, `--target=${t.bunTarget}`, "scripts/bin-dcui.ts", "--outfile", dcuiBin]);

    const srvBytes = fs.readFileSync(srvBin);
    const hostdBytes = fs.readFileSync(hostdBin);
    const dcuiBytes = fs.readFileSync(dcuiBin);

    checksums.push(
      buildDebPackage({
        outFile: path.join(ROOT, `dist/linux/opensphere-server_${VERSION}_${t.debArch}.deb`),
        pkgName: "opensphere-server",
        debArch: t.debArch,
        description: "OpenSphere v3 Multi-Hypervisor Control Plane (self-contained single binary + systemd service)",
        installedBytes: srvBytes.length,
        postinst: postinstServer,
        files: [
          { path: "usr/bin/opensphere-server", mode: 0o755, data: srvBytes },
          { path: "lib/systemd/system/opensphere-server.service", mode: 0o644, data: serverUnit },
          { path: "etc/opensphere", type: "dir", mode: 0o750 },
          { path: "var/lib/opensphere", type: "dir", mode: 0o750 },
        ],
      }),
    );

    checksums.push(
      buildDebPackage({
        outFile: path.join(ROOT, `dist/linux/opensphere-hostd_${VERSION}_${t.debArch}.deb`),
        pkgName: "opensphere-hostd",
        debArch: t.debArch,
        description: "OpenSphere Bare-Metal KVM/OVS/ZFS Hypervisor Host Daemon + tty1 DCUI",
        installedBytes: hostdBytes.length + dcuiBytes.length,
        postinst: null,
        files: [
          { path: "usr/bin/opensphere-hostd", mode: 0o755, data: hostdBytes },
          { path: "usr/bin/opensphere-dcui", mode: 0o755, data: dcuiBytes },
          { path: "lib/systemd/system/opensphere-hostd.service", mode: 0o644, data: hostdUnit },
          { path: "lib/systemd/system/opensphere-dcui.service", mode: 0o644, data: dcuiUnit },
        ],
      }),
    );

    // Also emit portable Linux .tar.gz for RHEL/Rocky/Alma/Arch/Alpine
    const tarGz = buildPosixTarGz([
      { path: "opensphere/bin/opensphere-server", mode: 0o755, data: srvBytes },
      { path: "opensphere/bin/opensphere-hostd", mode: 0o755, data: hostdBytes },
      { path: "opensphere/bin/opensphere-dcui", mode: 0o755, data: dcuiBytes },
      { path: "opensphere/systemd/opensphere-server.service", mode: 0o644, data: serverUnit },
      { path: "opensphere/systemd/opensphere-hostd.service", mode: 0o644, data: hostdUnit },
      { path: "opensphere/systemd/opensphere-dcui.service", mode: 0o644, data: dcuiUnit },
    ]);
    const tarPath = path.join(ROOT, `dist/linux/opensphere-linux-${t.debArch}-${VERSION}.tar.gz`);
    fs.writeFileSync(tarPath, tarGz);
    const tarSha = crypto.createHash("sha256").update(tarGz).digest("hex");
    checksums.push({ file: path.basename(tarPath), bytes: tarGz.length, sha256: tarSha });
    console.log(`[package:linux] wrote ${path.relative(ROOT, tarPath)} (${(tarGz.length / (1024 * 1024)).toFixed(2)} MiB)`);
  }

  const sumsFile = path.join(ROOT, "dist/linux/SHA256SUMS");
  fs.writeFileSync(sumsFile, checksums.map((c) => `${c.sha256}  ${c.file}`).join("\n") + "\n", "utf8");
} finally {
  run(process.execPath, ["scripts/embed-vfs.mjs", "--reset"]);
}
