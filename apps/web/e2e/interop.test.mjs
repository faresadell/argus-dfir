import test from "node:test";
import assert from "node:assert/strict";
import { inspectExport } from "../src/lib/autopsy.ts";
import { frameList, slicePcap } from "../src/lib/pcap.ts";

test("Frame selection is bounded, sorted and deduplicated", () => {
  assert.deepEqual(frameList("42, 1,42"), [1, 42]);
  for (const input of [
    "0",
    "-1",
    "1.2",
    "1;2",
    "200001",
    Array(257).fill("1").join(","),
  ])
    assert.throws(() => frameList(input));
});

for (const le of [true, false])
  for (const magic of [0xa1b2c3d4, 0xa1b23c4d]) {
    test(
      "Classic PCAP " + magic.toString(16) + (le ? " LE" : " BE"),
      async () => {
        const data = new DataView(new ArrayBuffer(41));
        data.setUint32(0, magic, le);
        data.setUint16(4, 2, le);
        data.setUint16(6, 4, le);
        data.setUint32(16, 65535, le);
        data.setUint32(20, 1, le);
        data.setUint32(32, 1, le);
        data.setUint32(36, 1, le);
        data.setUint8(40, 42);
        assert.deepEqual(
          await slicePcap(data.buffer, "1").blob.arrayBuffer(),
          data.buffer,
        );
        assert.throws(() => slicePcap(data.buffer.slice(0, 40), "1"), /length/);
        assert.throws(() => slicePcap(data.buffer.slice(0, 39), "1"), /header/);
        data.setUint32(32, 0xffffffff, le);
        assert.throws(() => slicePcap(data.buffer, "1"), /length/);
        data.setUint32(0, 0x0a0d0d0a);
        assert.throws(() => slicePcap(data.buffer, "1"), /PCAPNG/);
      },
    );
  }
test("Autopsy text checks handle quoted newlines and reject ambiguous structure", async () => {
  const check = (s, format = "CSV") =>
    inspectExport(new File([s], "sample"), format);
  assert.match(
    await check('name,detail\r\n"one","a,\nb""c"\r\n'),
    /1 data row · 2 columns/,
  );
  assert.match(await check('a,b\n1,"2'), /Unclosed/);
  assert.match(await check("a,b\n1"), /column count/);
  assert.match(
    await check("0|/test|42|r/rrwx|1|1|100|0|0|0|0", "body file"),
    /1 body record/,
  );
  assert.match(
    await check("0|/test|42|r/rrwx|1|1|100|bad|0|0|0", "body file"),
    /Unexpected/,
  );
  assert.match(await check(Uint8Array.of(255)), /UTF-8/);
});
