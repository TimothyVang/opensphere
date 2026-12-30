import { DcuiController, renderDcuiScreen } from "../apps/hostd/src/dcui.js";

if (process.argv.includes("--once")) {
  console.log(await renderDcuiScreen());
} else {
  const ctrl = new DcuiController();
  const draw = async () => {
    const body = ctrl.screen === "home" ? await renderDcuiScreen() : ctrl.renderMenu();
    process.stdout.write("\x1b[2J\x1b[H" + body + "\n");
  };
  await draw();
  const timer = setInterval(() => {
    if (ctrl.screen === "home") void draw();
  }, 5000);
  if (process.stdin.isTTY) {
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk: string) => {
      if (chunk === "\u0003") {
        clearInterval(timer);
        process.stdin.setRawMode(false);
        process.stdin.pause();
        return;
      }
      ctrl.handleKey(chunk);
      void draw();
    });
  }
}
