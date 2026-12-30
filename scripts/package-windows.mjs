import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const VERSION = pkg.version;

function run(bin, args, cwd = ROOT) {
  console.log(`[package:windows] $ ${bin} ${args.join(" ")}`);
  execFileSync(bin, args, { cwd, stdio: "inherit" });
}

run(process.execPath, ["node_modules/vite/bin/vite.js", "build", "apps/web"]);
run("cargo", ["build", "--release", "--manifest-path", "desktop/Cargo.toml"]);

const outDir = path.join(ROOT, "dist/windows");
fs.mkdirSync(outDir, { recursive: true });

const builtExe = path.join(ROOT, "desktop/target/release/opensphere-desktop.exe");
const portableExe = path.join(outDir, `OpenSphere-Desktop-${VERSION}-x64-portable.exe`);
fs.copyFileSync(builtExe, portableExe);

const icoSrc = path.join(ROOT, "desktop/icons/icon.ico");
fs.copyFileSync(icoSrc, path.join(outDir, "OpenSphere.ico"));

const installerPs1 = path.join(outDir, "Install-OpenSphere.ps1");
fs.writeFileSync(
  installerPs1,
  `$ErrorActionPreference = 'Stop'
$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\\OpenSphere'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force (Join-Path $PSScriptRoot 'OpenSphere-Desktop-${VERSION}-x64-portable.exe') (Join-Path $InstallDir 'OpenSphere.exe')
Copy-Item -Force (Join-Path $PSScriptRoot 'OpenSphere.ico') (Join-Path $InstallDir 'OpenSphere.ico')

# Register opensphere:// custom URI protocol in HKCU (no UAC elevation required)
$ProtoKey = 'HKCU:\\Software\\Classes\\opensphere'
New-Item -Force -Path $ProtoKey | Out-Null
Set-ItemProperty -Path $ProtoKey -Name '(Default)' -Value 'URL:OpenSphere Protocol'
Set-ItemProperty -Path $ProtoKey -Name 'URL Protocol' -Value ''
New-Item -Force -Path "$ProtoKey\\DefaultIcon" | Out-Null
Set-ItemProperty -Path "$ProtoKey\\DefaultIcon" -Name '(Default)' -Value "\`"$InstallDir\\OpenSphere.exe\`",0"
New-Item -Force -Path "$ProtoKey\\shell\\open\\command" | Out-Null
Set-ItemProperty -Path "$ProtoKey\\shell\\open\\command" -Name '(Default)' -Value "\`"$InstallDir\\OpenSphere.exe\`" \`"%1\`""

# Create Start Menu shortcut
$StartMenu = [Environment]::GetFolderPath('Programs')
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut((Join-Path $StartMenu 'OpenSphere.lnk'))
$Shortcut.TargetPath = Join-Path $InstallDir 'OpenSphere.exe'
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.IconLocation = Join-Path $InstallDir 'OpenSphere.ico'
$Shortcut.Description = 'OpenSphere Multi-Hypervisor Control Plane'
$Shortcut.Save()

# Register per-user Add/Remove Programs (Settings -> Installed Apps) entry
$UninstKey = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OpenSphereDesktop'
New-Item -Force -Path $UninstKey | Out-Null
Set-ItemProperty -Path $UninstKey -Name 'DisplayName' -Value 'OpenSphere'
Set-ItemProperty -Path $UninstKey -Name 'DisplayVersion' -Value '${VERSION}'
Set-ItemProperty -Path $UninstKey -Name 'Publisher' -Value 'OpenSphere Project'
Set-ItemProperty -Path $UninstKey -Name 'DisplayIcon' -Value (Join-Path $InstallDir 'OpenSphere.exe')
Set-ItemProperty -Path $UninstKey -Name 'InstallLocation' -Value $InstallDir
Set-ItemProperty -Path $UninstKey -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -Path $UninstKey -Name 'NoRepair' -Value 1 -Type DWord
Set-ItemProperty -Path $UninstKey -Name 'UninstallString' -Value "powershell.exe -NoProfile -Command \`"Remove-Item -Recurse -Force '$InstallDir'; Remove-Item -Force '$(Join-Path $StartMenu 'OpenSphere.lnk')' -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force '$ProtoKey','$UninstKey' -ErrorAction SilentlyContinue\`""

Write-Host "Installed OpenSphere ${VERSION} to $InstallDir\\OpenSphere.exe (Start Menu + opensphere:// URI registered)."
`,
  "utf8",
);

const exeBytes = fs.readFileSync(portableExe);
const sha = crypto.createHash("sha256").update(exeBytes).digest("hex");
fs.writeFileSync(path.join(outDir, "SHA256SUMS"), `${sha}  ${path.basename(portableExe)}\n`, "utf8");
console.log(
  `[package:windows] built ${path.relative(ROOT, portableExe)} (${(exeBytes.length / (1024 * 1024)).toFixed(2)} MiB, sha256=${sha.slice(0, 16)}…)`,
);
