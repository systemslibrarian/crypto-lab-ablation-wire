// Does the Challenge run a student's Python, and does it score it honestly?
//
// The panel's own tests (panel/src) run its rules against the real module in
// Node. They cannot see the page: that Python starts in its sandboxed frame,
// that a program gets its scenario and its answers are judged, that a program
// which breaks a rule is an error and never a win, that the console above keeps
// its address bar. This drives all of it in Chrome, with the files that ship.
//
// Run with: node .github/checks/challenge.mjs
// CHALLENGE_PICTURES=<folder> also saves pictures of the finished panel.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { withPage, reporter, CONTRAST, RUN_TOGETHER } from "./harness.mjs";

const r = reporter("challenge");
const program = (path) => readFile(new URL(`../../panel/python/${path}`, import.meta.url), "utf8");

const SOLUTION = await program("solutions/who_reads_the_message.py");
const STARTER = await program("starters/who_reads_the_message.py");
// The control thinks that the transport layer hides the message.
const PART = "or same_stream:\n        return True";
if (SOLUTION.split(PART).length !== 2) throw new Error("the control cannot be made from this solution");
const CONTROL = SOLUTION.replace(PART, 'or same_stream:\n        return not case["transport"]');
const DEFINE = "def predict(scenario) -> list[bool]:\n    ";

const pictures = process.env.CHALLENGE_PICTURES;
if (pictures) await mkdir(pictures, { recursive: true });

await r.run(() => withPage(async ({ ev, send, goto, logs, base }) => {
  const check = r.check;
  const panel = base + "#challenge";
  const text = (id) => ev(`document.getElementById(${JSON.stringify(id)}).textContent`);

  const until = async (expression, seconds, what) => {
    for (let i = 0; i < seconds * 5; i++) {
      if (await ev(expression)) return;
      await new Promise((done) => setTimeout(done, 200));
    }
    throw new Error(`waited ${seconds} s for ${what}`);
  };

  /* An address that differs only after the # does not load the page again. */
  const blank = async () => {
    await send("Page.navigate", { url: "about:blank" });
    await until(`location.href === 'about:blank'`, 10, "an empty page");
  };

  /** Start a run and wait for that run, not an earlier one, to finish. */
  const run = async (source, trials = 10) => {
    const previous = await ev(`(() => {
      const set = (id, value) => {
        const field = document.getElementById(id);
        field.value = value;
        field.dispatchEvent(new Event('input', { bubbles: true }));
      };
      const before = document.getElementById('student-state').dataset.runId ?? '';
      set('student-code', ${JSON.stringify(source)});
      set('student-trials', '${trials}');
      document.getElementById('student-run').click();
      return before;
    })()`);
    await until(`(() => {
      const s = document.getElementById('student-state').dataset;
      return (s.runId ?? '') !== ${JSON.stringify(previous)} && /^(complete|error)$/.test(s.state);
    })()`, 120, "a run to finish");
    return {
      state: await ev(`document.getElementById('student-state').dataset.state`),
      says: await text("student-state"),
      wins: Number(await text("student-wins")),
      completed: Number(await text("student-completed")),
    };
  };
  const picture = async (name) => {
    if (!pictures) return;
    const clip = await ev(`(() => {
      const b = document.getElementById('challenge').getBoundingClientRect();
      return { x: Math.max(0, b.x + scrollX - 12), y: b.y + scrollY - 12, width: b.width + 24, height: b.height + 24, scale: 1 };
    })()`);
    const { data } = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip });
    await writeFile(join(pictures, name + ".png"), Buffer.from(data, "base64"));
  };

  /* Which of the two console modes shows, by the switch and by the page itself. */
  const mode = () => ev(`(() => {
    const on = (id) => document.getElementById(id).getAttribute('aria-pressed') === 'true';
    const card = !document.getElementById('lab-card').hidden;
    if (on('mode-guided') && !on('mode-explore') && card) return 'guided';
    if (on('mode-explore') && !on('mode-guided') && !card) return 'explore';
    return 'mixed';
  })()`);
  /* Do something that changes the address, and return once every listener has seen the change. */
  const follow = (action) => ev(`new Promise((done) => {
    addEventListener('hashchange', () => setTimeout(done), { once: true });
    ${action};
  })`);
  const inView = `(() => {
    const top = document.querySelector('#challenge h2').getBoundingClientRect().top;
    return top > 0 && top < innerHeight;
  })()`;
  const atChallenge = `location.hash === '#challenge' && ${inView}`;

  // ------------------------------------------------------- before any run
  // Noted when the HTML is parsed: the panel, which comes later, must not be what adds it.
  await send("Page.addScriptToEvaluateOnNewDocument", { source: `document.addEventListener('DOMContentLoaded', () => {
    const callout = document.querySelector('.cl-hero')?.nextElementSibling;
    window.calloutAtStart = callout?.classList.contains('challenge-callout') &&
      callout.getClientRects().length > 0 && callout.textContent.trim();
  });` });
  await goto(base);
  check("layout: the callout is there before the panel loads",
    (await ev(`window.calloutAtStart`)) === "🎯 Challenge — write your own attack in Python and measure it →" &&
    await ev(`(async () => new DOMParser().parseFromString(await (await fetch(location.pathname)).text(), 'text/html')
      .querySelectorAll('.cl-hero + .challenge-callout a[href="#challenge"]').length === 1)()`),
    String(await ev(`window.calloutAtStart`)));
  await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
  check("layout: the callout stands under the hero and leads to the panel",
    await ev(`document.querySelector('.cl-hero').nextElementSibling.querySelector('a').getAttribute('href') === '#challenge'`));
  check("layout: there is one callout after the panel has loaded",
    await ev(`document.querySelectorAll('.challenge-callout').length === 1`));
  check("layout: the panel has the shared parts, in order",
    (await ev(`[...document.querySelectorAll('[data-challenge-part]')].map((e) => e.dataset.challengePart).join()`))
      === "title,goal,intro,reference,editor,execution,results,solution,share,kit");
  check("layout: the strip ends with the Challenge",
    await ev(`[...document.querySelectorAll('.exhibit-strip-item')].pop().getAttribute('href') === '#challenge'`));
  check("the editor starts with the starter", (await ev(`document.getElementById('student-code').value`)) === STARTER);
  check("no Python is loaded before the first run",
    await ev(`performance.getEntriesByType('resource').every((e) => !e.name.includes('/pyodide/'))`));
  check("the take-home kit is a zip file", await ev(`(async () => {
    const link = document.querySelector('#student-python-kit a');
    const bytes = new Uint8Array(await (await fetch(link.href)).arrayBuffer());
    return bytes[0] === 0x50 && bytes[1] === 0x4b;
  })()`));
  check("the console still opens on experiment one and writes its own address",
    /^#m=g&s=1&/.test(await ev(`location.hash`)) && (await mode()) === "guided", await ev(`location.hash`));

  // ---------------------------------------------------- the address bar
  for (const name of ["challenge", "student-adversary", "attack-challenge"]) {
    await blank();
    await goto(`${base}#${name}`);
    await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
    check(`link: #${name} opens the panel`,
      await ev(`location.hash === '#challenge' && (() => {
        const top = document.querySelector('#challenge h2').getBoundingClientRect().top;
        return top > 0 && top < innerHeight;
      })()`), await ev(`location.hash`));
    check(`link: #${name} opens the full console, not the guided lab`, (await mode()) === "explore", await mode());

    // The same link inside an open page, from each mode. The switch works by hand before it.
    for (const from of ["guided", "explore"]) {
      await ev(`document.getElementById('mode-${from}').click()`);
      const before = await mode();
      const wrote = await ev(`location.hash`);
      await follow(`scrollTo({ top: 0, behavior: 'instant' }); location.hash = '${name}'`);
      await until(atChallenge, 10, `#${name} to open the panel`);
      check(`link: #${name} followed from the ${from} mode opens the full console`,
        before === from && wrote.startsWith(`#m=${from[0]}`) && (await mode()) === "explore", `${before}, then ${await mode()}`);
    }
  }
  for (const from of ["guided", "explore"]) {
    await blank();
    await goto(base);
    await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
    await ev(`document.getElementById('mode-${from}').click()`);
    await follow(`document.querySelector('.challenge-callout a').click()`);
    await until(atChallenge, 10, "the callout to open the panel");
    check(`the callout, from the ${from} mode, opens the Challenge in the full console`, (await mode()) === "explore", await mode());
  }
  // The strip keeps the console's own address, so no hashchange switches the mode for it.
  for (const from of ["guided", "explore"]) {
    await blank();
    await goto(base);
    await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
    await ev(`document.getElementById('mode-${from}').click()`);
    const before = await mode();
    await ev(`document.querySelector('.exhibit-strip-item[href="#challenge"]').click()`);
    await until(inView, 10, "the strip to open the panel");
    check(`the strip's Challenge link, from the ${from} mode, opens it in the full console`,
      before === from && (await mode()) === "explore", `${before}, then ${await mode()}`);
    check(`the strip's Challenge link, from the ${from} mode, moves the focus and keeps the console's address`,
      await ev(`document.activeElement.id === 'challenge' && location.hash.startsWith('#m=e&')`), await ev(`location.hash`));
  }
  await ev(`document.querySelector('.exhibit-strip-item[href="#lab-card"]').click()`);
  check("the strip's other links leave the mode alone", (await mode()) === "explore", await mode());
  // A new link to the Challenge fails here until it is tested above.
  const routes = await ev(`[...document.querySelectorAll('a[href]')]
    .filter((a) => a.pathname === location.pathname && /^#(challenge|student-adversary|attack-challenge|share=.*)$/.test(a.hash))
    .map((a) => a.closest('.challenge-callout, .exhibit-strip')?.className ?? a.outerHTML)`);
  check("the callout and the strip hold the only links to the Challenge",
    routes.join() === "challenge-callout,exhibit-strip", routes.join(" | "));
  await ev(`document.getElementById('mode-guided').click()`);
  check("the guided lab can be chosen again after the Challenge", (await mode()) === "guided" &&
    /^#m=g&s=1&/.test(await ev(`location.hash`)), await ev(`location.hash`));

  // --------------------------------------------------------------- runs
  const starter = await run(STARTER);
  check("the starter wins no game", starter.state === "complete" && starter.completed === 10 && starter.wins === 0,
    JSON.stringify(starter));
  const control = await run(CONTROL);
  check("a program that trusts the transport layer wins no game",
    control.state === "complete" && control.completed === 10 && control.wins === 0, JSON.stringify(control));
  const lost = await text("student-trial");
  check("a lost game says what really happened",
    /Your program predicted that the adversary cannot read it\. (Nothing was encrypted|Without key agreement|The nonce and the key)/.test(lost),
    lost.replace(/\s+/g, " ").slice(0, 200));
  const solution = await run(SOLUTION);
  check("the worked solution wins every game",
    solution.state === "complete" && solution.wins === 10, JSON.stringify(solution));
  check("the page shows what the program received", /adversary/.test(await text("student-trace")));
  await ev(`document.querySelector('#student-worked summary').click()`);
  check("the solution on the page is the program that was just measured",
    (await text("student-worked-code")) === SOLUTION);

  // ------------------------------------------------- the finished panel
  // A link opens the Challenge in Explore, and a reader can go back to the guided lab beside it.
  for (const from of ["explore", "guided"]) {
    await ev(`document.getElementById('mode-${from}').click()`);
    check(`layout: the finished panel is there in the ${from} mode`,
      (await mode()) === from && (await text("student-wins")) === "10", await mode());
    for (const [width, name] of [[1280, "desktop"], [390, "phone"], [320, "small phone"]]) {
      await send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
      await new Promise((done) => setTimeout(done, 300));
      check(`layout: the finished panel fits a ${name} screen (${from})`, await ev(`(() => {
        const p = document.getElementById('challenge');
        return p.scrollWidth <= p.clientWidth + 1 &&
               document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1;
      })()`));
      const faint = await ev(CONTRAST);
      check(`contrast: every text of the finished page meets WCAG AA (${name}, ${from})`, faint.length === 0, faint.slice(0, 4).join(" | "));
      const joined = await ev(RUN_TOGETHER("#challenge *"));
      check(`no two fields of the panel render as one word (${name}, ${from})`, joined.length === 0, joined.slice(0, 4).join(" | "));
      // Fitting is not enough: the console's sticky column once slid over the panel.
      // Scroll through all of it and ask the browser what is on top at each place.
      const covered = await ev(`(() => {
        const p = document.getElementById('challenge');
        const bar = document.querySelector('.cl-topbar').getBoundingClientRect().height;
        const top = p.getBoundingClientRect().top + scrollY, bad = [];
        for (let y = 0; y < p.offsetHeight; y += 300) {
          scrollTo({ top: top + y - bar - 60, behavior: 'instant' });
          const b = p.getBoundingClientRect();
          for (const part of [0.05, 0.2, 0.5, 0.95]) {
            for (const line of [bar + 70, innerHeight / 2, innerHeight - 20]) {
              if (line <= b.top || line >= b.bottom) continue;
              const hit = document.elementFromPoint(b.left + b.width * part, line);
              if (!p.contains(hit)) bad.push(y + ': ' + (hit?.className || hit?.tagName));
            }
          }
        }
        return bad;
      })()`);
      check(`layout: nothing covers the panel while it is read (${name}, ${from})`, covered.length === 0, covered.slice(0, 4).join(" | "));
      await picture(`challenge-${width}-${from}`);
    }
  }
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  check("nothing on the page or in the runs wrote an error to the console", logs.length === 0, logs.slice(0, 3).join(" | "));

  // ---------------------------------------- programs that break a rule
  for (const [body, says] of [
    ["return scenario.info(1)", "nothing between the parentheses"],
    ["return [bool(scenario.info()) for _ in range(9)]", "at most 8 calls"],
    ["return True", "must return a list of 8 predictions, one for each case"],
    ["return [True, False]", "must return exactly 8 predictions, one for each case, but the list has 2"],
    ["return [1] + [True] * 7", "Item 0 of your list is not True or False"],
    ['raise RuntimeError("student marker")', "student marker"],
    ["pass", "finished without returning anything"],
    ["while True:\n        pass", "exceeded its 4000 ms time limit"],
  ]) {
    const got = await run(DEFINE + body + "\n");
    check(`an error, never a win: ${body.split("\n")[0]}`,
      got.state === "error" && got.says.includes(says) && got.wins === 0, got.says.replace(/\s+/g, " ").slice(0, 160));
  }
  const after = await run(SOLUTION);
  check("the run after an error is clean", after.state === "complete" && after.wins === 10, JSON.stringify(after));

  // ------------------------------------------------------- shared links
  await ev(`(() => {
    const code = document.getElementById('student-code');
    code.value = ${JSON.stringify(CONTROL)};
    code.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('student-share').click();
  })()`);
  await until(`/#share=/.test(document.getElementById('student-share-link').value ?? '')`, 10, "the link");
  const link = await ev(`document.getElementById('student-share-link').value`);
  await blank();
  await goto(link);
  await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
  await until(`document.getElementById('student-code').value === ${JSON.stringify(CONTROL)}`, 10, "the shared program");
  check("a shared link opens the full console too", (await mode()) === "explore", await mode());
  check("a shared link brings the program and does not run it",
    (await text("student-completed")) === "0" &&
    await ev(`performance.getEntriesByType('resource').every((e) => !e.name.includes('/pyodide/'))`));

  // The same link in a page that is already open: the address changes and nothing reloads.
  const shared = new URL(link).hash;
  const says = () => ev(`document.getElementById('student-share-status').textContent`);
  await blank();
  await goto(base);
  await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
  await ev(`(() => { location.hash = ${JSON.stringify(shared)}; })()`);
  await until(`document.getElementById('student-code').value === ${JSON.stringify(CONTROL)}`, 10, "the shared program in an open page");
  check("a shared link opened in an open page loads its program and does not run it",
    (await says()).includes("It has not been run") && (await text("student-attempted")) === "0" && (await mode()) === "explore", await says());
  await ev(`(() => {
    const code = document.getElementById('student-code');
    code.value = ${JSON.stringify("# my own line\n" + CONTROL)};
    code.dispatchEvent(new Event('input', { bubbles: true }));
    location.hash = '#share=not-really-base64!!';
  })()`);
  await until(`/damaged/.test(document.getElementById('student-share-status').textContent)`, 10, "the damaged link's notice");
  await ev(`(() => { location.hash = ${JSON.stringify(shared)}; })()`);
  await until(`!document.getElementById('student-share-load').hidden`, 10, "the offer");
  check("a shared link never replaces the reader's own program by itself",
    (await ev(`document.getElementById('student-code').value.startsWith('# my own line')`)) && (await says()).includes("Your own program is still in the editor"), await says());
  await ev(`document.getElementById('student-share-load').click()`);
  check("the reader can then load it, and it still does not run",
    (await ev(`document.getElementById('student-code').value === ${JSON.stringify(CONTROL)}`)) && (await text("student-attempted")) === "0");

  // --------------------------------------------------- without the module
  await send("Network.setBlockedURLs", { urls: ["*/pkg/*"] });
  await blank();
  await send("Page.navigate", { url: base });
  await until(`!!document.getElementById('fatal') && !document.getElementById('fatal').classList.contains('hidden')`, 20, "the notice");
  check("without the module, no callout leads to a missing Challenge",
    await ev(`document.querySelectorAll('.challenge-callout').length === 0`));

  // --------------------------------------------------- without Python
  await send("Network.setBlockedURLs", { urls: ["*/pyodide/*"] });
  await blank();
  await goto(panel);
  await until(`!!document.querySelector('#challenge h2')`, 20, "the panel");
  const offline = await run(SOLUTION);
  check("when Python cannot load, the page says so and still offers the kit",
    offline.state === "error" && offline.says.includes("Python could not be loaded") &&
    await ev(`document.querySelector('#student-python-kit a').getClientRects().length > 0`),
    offline.says.replace(/\s+/g, " ").slice(0, 160));
}));
