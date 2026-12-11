import {commands, config, connectionEvent, defaults, execute, requestCommand} from "./terminal-model.mjs";

const el = id => document.getElementById(id);
const query = selector => [...document.querySelectorAll(selector)];
const screen = el("screen");
const intro = [...screen.children].map(node => node.textContent);
const input = el("command");
const profile = el("profile");
const port = el("port");
const values = () => ({name: profile.value, port: port.value});
let state = "stopped";
let history = [];
let cursor = 0;

function print(text, className) {
  const row = document.createElement("p");
  row.textContent = text;
  if (className) row.className = className;
  screen.append(row);
  while (screen.childElementCount > 250) screen.firstElementChild.remove();
  screen.scrollTop = screen.scrollHeight;
}

function render() {
  el("state").dataset.state = state;
  el("state").textContent = {stopped: "Stopped", connected: "Connected", reconnecting: "Reconnecting"}[state];
  el("drop").disabled = state !== "connected";
  el("restore").disabled = state !== "reconnecting";
  profile.disabled = port.disabled = state !== "stopped";
  el("toml").textContent = config(values());
  const request = document.querySelector('[data-command="request"]');
  request.title = requestCommand(values().port);
}

function commit({state: next, lines}) {
  state = next;
  lines.forEach(line => print(line));
  render();
}

function run(command) {
  if (!command.trim()) return;
  print("$ " + command, "prompt");
  history.push(command);
  if (history.length > 100) history.shift();
  cursor = history.length;
  commit(execute(command, state, values()));
}

for (const button of query("[data-command]")) {
  const key = button.dataset.command;
  if (commands[key] && key !== "request") button.title = commands[key];
  button.addEventListener("click", () => run(key === "request" ? requestCommand(values().port) : commands[key]));
}

el("command-form").addEventListener("submit", event => {
  event.preventDefault();
  run(input.value);
  input.value = "";
});

input.addEventListener("keydown", event => {
  if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
  event.preventDefault();
  cursor = Math.max(0, Math.min(history.length, cursor + (event.key === "ArrowUp" ? -1 : 1)));
  input.value = history[cursor] ?? "";
});

el("drop").addEventListener("click", () => commit(connectionEvent(state, "drop")));
el("restore").addEventListener("click", () => commit(connectionEvent(state, "restore")));
el("reset").addEventListener("click", () => {
  state = "stopped";
  history = [];
  cursor = 0;
  input.value = "";
  profile.value = defaults.name;
  port.value = defaults.port;
  el("copy-state").textContent = "";
  screen.replaceChildren();
  intro.forEach(line => print(line));
  render();
});

for (const field of [profile, port]) field.addEventListener("input", render);
el("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(config(values()));
    el("copy-state").textContent = "Copied.";
  } catch {
    const range = document.createRange();
    range.selectNodeContents(el("toml"));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    el("copy-state").textContent = "Selected. Use your device’s Copy command.";
  }
});
render();
