import assert from "node:assert/strict";
import test from "node:test";
import { charToKeysym, needsShift, textToKeyEvents } from "../packages/console-sdk/src/keycodes.js";

const SHIFT = 0xffe1;

test("console keyboard: shifted characters reach the guest with Shift held", () => {
  for (const ch of ["A", "Z", "!", "@", "#", "$", "%", "^", "&", "*", "(", ")", "_", "+", "{", "}", "|", ":", '"', "<", ">", "?", "~"]) {
    assert.equal(needsShift(charToKeysym(ch)), true, `${ch} needs Shift`);
  }
  for (const ch of ["a", "z", "1", "0", "-", "=", "[", "]", "\\", ";", "'", ",", ".", "/", "`", " "]) {
    assert.equal(needsShift(charToKeysym(ch)), false, `${ch} does not need Shift`);
  }
  // "aB!" -> a, Shift+B, Shift+!
  assert.deepEqual(textToKeyEvents("aB!"), [
    [0x61, true], [0x61, false],
    [SHIFT, true], [0x42, true], [0x42, false], [SHIFT, false],
    [SHIFT, true], [0x21, true], [0x21, false], [SHIFT, false],
  ]);
  assert.deepEqual(textToKeyEvents("\n"), [[0xff0d, true], [0xff0d, false]]);
});
