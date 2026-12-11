import test from "node:test";
import assert from "node:assert/strict";
import {commands, config, connectionEvent, defaults, errors, execute, requestCommand} from "../src/demo/terminal-model.mjs";

test("documented local-forward TOML keeps loopback and strict known hosts", () => {
  const toml = config(defaults);
  for (const fragment of ['[[profiles]]', 'protocol = "ssh2"', 'method = "agent"', 'strict = true',
    '[[profiles.forwards]]', 'type = "local"', 'bind = "127.0.0.1:8080"', 'target_resolve = "remote"']) {
    assert.ok(toml.includes(fragment), fragment);
  }
  assert.deepEqual(errors(defaults), []);
});

test("validating checks demo input and foreground run rejects invalid ports", () => {
  const values = {name: "other-profile", port: "65536"};
  assert.match(execute(commands.validate, "stopped", values).lines.join("\n"), /profiles\[0\]\.forwards\[0\]\.bind/);
  assert.equal(execute(commands.run, "stopped", values).state, "stopped");
  values.port = "9001";
  assert.deepEqual(execute(commands.validate, "stopped", values).lines, ["ok: spt.toml (1 profile(s))"]);
  assert.match(config(values), /127\.0\.0\.1:9001/);
  assert.match(requestCommand(values.port), /9001/);
});

test("start, request, loss, inspect, restore, request and stop are coherent", () => {
  let state = execute(commands.run, "stopped", defaults).state;
  assert.equal(state, "connected");
  assert.match(execute(commands.request, state, defaults).lines[0], /"status":"ok"/);
  state = connectionEvent(state, "drop").state;
  assert.equal(state, "reconnecting");
  assert.match(execute(commands.status, state, defaults).lines[0], /reconnecting/);
  assert.match(execute(commands.request, state, defaults).lines[0], /failed/);
  state = connectionEvent(state, "restore").state;
  assert.equal(state, "connected");
  assert.match(execute(commands.request, state, defaults).lines[0], /"status":"ok"/);
  assert.equal(execute(commands.stop, state, defaults).state, "stopped");
});

test("unknown commands or shell operators are never interpreted", () => {
  for (const candidate of ["ssh bastion.example.com", "sh", commands.run + " ; echo unsafe",
    "curl https://service.example.com/", "spt tunnel run --foreground --config /etc/spt.toml"]) {
    const result = execute(candidate, "stopped", defaults);
    assert.equal(result.state, "stopped");
    assert.match(result.lines[0], /unavailable/);
  }
});
