import assert from "node:assert/strict";
import { withPage } from "./harness.mjs";

await withPage(async ({ ev, goto, base }) => {
  await goto(base, 390, 844);
  const result = await ev(String.raw`(async () => {
    const by = (id) => document.getElementById(id);
    const text = (id) => by(id).textContent.trim();
    by("mode-explore").click();
    for (const [id, value] of [["msg1", "Classroom cloud"], ["msg2", "Ocean €"]]) {
      by(id).value = value;
      by(id).dispatchEvent(new Event("input", { bubbles: true }));
    }

    let copied;
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: async (value) => { copied = value; } },
    });
    by("copy-link").click();
    await Promise.resolve();
    const params = new URLSearchParams(new URL(copied).hash.slice(1));
    const description = by("copy-link").getAttribute("aria-describedby");
    const inputsDescribed = ["msg1", "msg2"].every((id) =>
      by(id).getAttribute("aria-describedby") === description);
    for (let i = 0; i < 30 && text("recv-msg") !== "Classroom cloud"; i++) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    const receiver = text("recv-msg");
    const verdict = text("verdict-tag");

    const metrics = () => Array.from(by("wire-meta").querySelectorAll(".v"), (el) => el.textContent);
    const first = metrics();
    document.querySelector('[data-frame="1"]').click();
    const second = metrics();

    const luminance = (color) => color.match(/\d+/g).slice(0, 3).map(Number)
      .map((v) => v / 255)
      .map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
      .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
    const padding = by("hexdump").querySelector(".bytes .b-padding");
    const ciphertext = by("hexdump").querySelector(".bytes .b-ciphertext");
    const contrast = ["dark", "light"].map((theme) => {
      document.documentElement.dataset.theme = theme;
      const ink = getComputedStyle(padding).color;
      const foreground = luminance(ink);
      const background = luminance(getComputedStyle(by("hexdump")).backgroundColor);
      return {
        ratio: (Math.max(foreground, background) + 0.05) / (Math.min(foreground, background) + 0.05),
        distinct: ink !== getComputedStyle(ciphertext).color,
      };
    });

    return {
      messages: [params.get("m1"), params.get("m2")],
      warning: text(description), inputsDescribed, receiver, verdict,
      caption: text("sw-authenticate-desc"), badge: text("sig-badge"),
      first, second, contrast,
      fitsViewport: document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1,
    };
  })()`);

  assert.deepEqual(result.messages, ["Classroom cloud", "Ocean €"]);
  assert.match(result.warning, /address bar and copied link include both edited messages in readable text/);
  assert.equal(result.inputsDescribed, true);
  assert.equal(result.receiver, "Classroom cloud");
  assert.equal(result.verdict, "MetadataOnly");
  assert.match(result.badge, /ML-DSA-65/);
  assert.match(result.caption, /^ML-DSA-65 signs the responder hello context:/);
  assert.match(result.caption, /finalized transcript adds the signature and initiator encapsulation ciphertext/);
  for (const [metrics, message] of [[result.first, "Classroom cloud"], [result.second, "Ocean €"]]) {
    const expected = Buffer.byteLength(message);
    assert.equal(metrics[1], `${expected} bytes`);
    assert.equal(Number(metrics[2]), parseInt(metrics[0], 10) - expected);
  }
  assert.ok(result.contrast.every((x) => x.ratio >= 4.5 && x.distinct), JSON.stringify(result.contrast));
  assert.equal(result.fitsViewport, true);
  console.log("Ordinary delivery, sharing warning, signed scope, independent frame lengths, and dark/light padding contrast passed.", result.contrast);
});
