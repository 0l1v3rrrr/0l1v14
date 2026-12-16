const fs = require("fs");

const CDP_PORT = 9333;
const APP_URL = "http://127.0.0.1:8787/";
const SCREENSHOT = process.argv[2] || "ui-live.png";

async function main() {
  const targetList = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();
  const target = targetList.find((item) => item.type === "page");
  if (!target) {
    throw new Error("No page target");
  }
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  let nextId = 0;
  const pending = new Map();
  const exceptions = [];
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = reject;
  });
  socket.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) {
        reject(new Error(JSON.stringify(message.error)));
      } else {
        resolve(message.result);
      }
      return;
    }
    if (message.method === "Runtime.exceptionThrown") {
      exceptions.push(message.params.exceptionDetails);
    }
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
  const evaluate = async (expression) => {
    const result = await send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    return result.result.value;
  };
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Page.navigate", { url: APP_URL });
  await sleep(1800);

  const before = JSON.parse(
    await evaluate(
      `JSON.stringify({
        health: document.querySelector("#health-text").textContent,
        status: document.querySelector("#job-status").dataset.state,
        history: document.querySelectorAll(".history-item").length,
        formError: document.querySelector("#form-error").textContent
      })`,
    ),
  );
  if (before.health !== "SQLMap 就绪") {
    throw new Error(`Health check failed: ${JSON.stringify(before)}`);
  }
  if (before.history === 0) {
    throw new Error("Expected at least one seeded history item");
  }

  const submitted = JSON.parse(
    await evaluate(
      `(() => {
        const url = document.querySelector("#target-url");
        url.value = "http://127.0.0.1:8099/?id=1";
        const auth = document.querySelector("#authorized");
        if (!auth.checked) auth.click();
        const dump = document.querySelector('input[name="mode"][value="dump"]');
        if (!dump.checked) dump.click();
        document.querySelector("#run-form").requestSubmit();
        return JSON.stringify({
          value: url.value,
          auth: auth.checked,
          mode: dump.checked,
          rowLimitDisabled: document.querySelector("#row-limit").disabled
        });
      })()`,
    ),
  );
  if (!submitted.auth || !submitted.mode || submitted.rowLimitDisabled) {
    throw new Error(`Form state incorrect: ${JSON.stringify(submitted)}`);
  }

  let snapshot = null;
  for (let index = 0; index < 30; index += 1) {
    await sleep(500);
    snapshot = JSON.parse(
      await evaluate(
        `JSON.stringify({
          status: document.querySelector("#job-status").dataset.state,
          statusText: document.querySelector("#job-status").textContent,
          flags: [...document.querySelectorAll(".flag-chip")].map((el) => el.textContent),
          logs: document.querySelectorAll(".log-line").length,
          history: document.querySelectorAll(".history-item").length,
          formError: document.querySelector("#form-error").textContent,
          runningDisabled: document.querySelector("#run-btn").disabled,
          target: document.querySelector("#target-shown").textContent
        })`,
      ),
    );
    if (snapshot.status === "completed" && snapshot.logs > 0) {
      break;
    }
    if (snapshot.status === "failed" || snapshot.status === "timeout") {
      throw new Error(`Job ended as ${snapshot.status}: ${JSON.stringify(snapshot)}`);
    }
  }
  if (!snapshot || snapshot.status !== "completed") {
    throw new Error(`Job did not complete: ${JSON.stringify(snapshot)}`);
  }
  if (!snapshot.flags.includes("flag{demo_sqlmap_ctf}")) {
    throw new Error(`Flag missing: ${JSON.stringify(snapshot)}`);
  }
  if (snapshot.formError) {
    throw new Error(`Form error visible: ${snapshot.formError}`);
  }
  if (exceptions.length > 0) {
    throw new Error(`Browser exceptions: ${JSON.stringify(exceptions)}`);
  }

  const screenshot = await send("Page.captureScreenshot", {
    format: "png",
    captureBeyondViewport: false,
  });
  fs.writeFileSync(SCREENSHOT, Buffer.from(screenshot.data, "base64"));
  console.log(JSON.stringify({ before, submitted, snapshot, exceptions: exceptions.length }, null, 2));
  socket.close();
}

main().catch((error) => {
  console.error(error.stack || String(error));
  process.exitCode = 1;
});
