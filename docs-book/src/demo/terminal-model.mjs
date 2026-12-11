// Browser-only model for the documented single-profile, local TCP fixture.
export const defaults = Object.freeze({name: "minimal", port: "8080"});
export const commands = Object.freeze({
  show: "cat spt.toml",
  validate: "spt config validate --config spt.toml",
  run: "spt tunnel run --foreground --config spt.toml",
  status: "spt tunnel status --config spt.toml",
  request: "curl http://127.0.0.1:8080/",
  stop: "spt tunnel stop --config spt.toml"
});

export function config({name, port}) {
  return `version = 1

[[profiles]]
name = ${JSON.stringify(name)}
enabled = true
protocol = "ssh2"
host = "bastion.example.com"
port = 22
user = "alice"

[profiles.auth]
method = "agent"

[profiles.trust]
mode = "known_hosts"
known_hosts_file = "~/.ssh/known_hosts"
strict = true

[[profiles.forwards]]
name = "web"
type = "local"
transport = "tcp"
bind = ${JSON.stringify("127.0.0.1:" + port)}
target = "service.example.com:80"
target_resolve = "remote"
required = true
`;
}

// Only the two exposed fixture fields are checked; this isn't spt's TOML validator.
export function errors({name, port}) {
  const issues = [];
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(name)) {
    issues.push("profiles[0].name: use 1–32 letters, digits, hyphens or underscores; start with a letter or digit.");
  }
  if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
    issues.push("profiles[0].forwards[0].bind: enter a TCP port from 1 to 65535.");
  }
  return issues;
}

export function requestCommand(port) {
  return "curl http://127.0.0.1:" + port + "/";
}

export function execute(input, state, values) {
  const command = input.trim().replace(/ +/g, " ");
  const {name, port} = values;
  const issues = errors(values);
  const next = (lines, newState = state) => ({state: newState, lines});
  switch (command) {
    case commands.show:
      return next([config(values).trimEnd()]);
    case commands.validate:
      return next(issues.length ? ["Demo fixture rejected:", ...issues] : ["ok: spt.toml (1 profile(s))"]);
    case commands.run:
      if (state !== "stopped") return next(["Demo supervisor is already running. Inspect status or stop it first."]);
      if (issues.length) return next(["Demo fixture rejected:", ...issues]);
      return next([
        "Connecting to bastion.example.com:22 (SSH2)…",
        "SSH agent authentication accepted; host key matched the sample known_hosts entry.",
        `web: 127.0.0.1:${port} → service.example.com:80`,
        "Sample supervisor is running. Use the same demo console to simulate a second shell."
      ], "connected");
    case commands.status:
      if (state === "stopped") return next(["No running sample supervisor."]);
      return next([
        `Profile ${name}: ${state}`,
        `  web: 127.0.0.1:${port} → service.example.com:80 (${state === "connected" ? "healthy" : "waiting"})`
      ]);
    case commands.stop:
      return state === "stopped" ? next(["No running sample supervisor."]) :
        next(["Simulated graceful stop complete."], "stopped");
    default:
      if (command === requestCommand(port)) {
        return next(state === "connected" ?
          ['{"service":"sample web","status":"ok"}'] :
          ["Sample request failed: the forward is not connected."]);
      }
      return next(["Command unavailable in this sandbox. Choose one of the sample commands above."]);
  }
}

export function connectionEvent(state, event) {
  if (state === "connected" && event === "drop") return {
    state: "reconnecting",
    lines: ["[demo event] SSH connection dropped.", "The supervisor waits before trying again; the forward is temporarily unavailable."]
  };
  if (state === "reconnecting" && event === "restore") return {
    state: "connected",
    lines: ["[demo event] Simulated network restored.", "SSH reconnected and the sample forward is healthy."]
  };
  return {state, lines: ["Start a sample connection first, or simulate a drop before restoring it."]};
}
