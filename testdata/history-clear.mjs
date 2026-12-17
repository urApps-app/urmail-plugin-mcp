import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

// Exercise the shipped handlers with a delayed gateway, including stale responses.
const html = readFileSync("ui/app.html", "utf8");
const start = html.indexOf("let historyRequest =");
const end = html.indexOf("function currentCatalogList(", start);
assert.ok(start > 0 && end > start);
const button = { disabled: false };
const state = { historyOffset: 0 };
const deletes = [];
let finishRead, finishDelete, finishProbe;
let firstRead = true;
let status;
const ui = vm.createContext({
  state, URLSearchParams, HISTORY_LIMIT: 50,
  document: { getElementById: () => button },
  openModal: opts => { state.modalHandler = opts.onConfirm; },
  closeModal: () => { state.modalHandler = null; },
  setStatusLine: (_, text) => { status = text; },
  renderHistory() {},
  formatErrorMessage: String,
  t: key => key,
  apiRpc(method, path) {
    if (method === "GET") {
      if (firstRead) {
        firstRead = false;
        return new Promise(resolve => { finishRead = resolve; });
      }
      return { items: ["new"] };
    }
    if (method === "DELETE") {
      deletes.push(path);
      if (deletes.length === 1) return new Promise(resolve => { finishDelete = resolve; });
      return { remaining: 0 };
    }
    if (deletes.length === 1) {
      assert.equal(path, "/history/prepare?snapshot=a");
      if (!finishProbe) return new Promise(resolve => { finishProbe = resolve; });
    }
    return { snapshot: deletes.length < 2 ? "a" : "b", deleted: 0, remaining: 1 };
  },
});
vm.runInContext(html.slice(start, end), ui);
const staleRead = ui.loadHistory();
await ui.confirmClearHistory();
const confirm = state.modalHandler;
const pending = confirm();
await confirm();
await ui.confirmClearHistory();
assert.equal(button.disabled, true);
assert.equal(state.modalHandler, null);
assert.equal(deletes.length, 1);
finishDelete({ remaining: 1 });
await new Promise(resolve => setImmediate(resolve));
assert.equal(button.disabled, true);
finishProbe({ deleted: 2, remaining: 1 });
await pending;
assert.match(status, /hist_partial/);
assert.equal(button.disabled, false);

await ui.confirmClearHistory();
await confirm();
assert.equal(deletes.length, 1);
await state.modalHandler();
assert.match(status, /hist_cleared/);
await ui.confirmClearHistory();
await state.modalHandler();
assert.deepEqual(deletes, ["/history?snapshot=a", "/history?snapshot=a", "/history?snapshot=b"]);
finishRead({ items: ["stale"] });
await staleRead;
assert.deepEqual(state.historyItems, ["new"]);
