import test from 'node:test';
import assert from 'node:assert/strict';
import { assess, categories, findScenarios, scenarios, verdicts } from '../src/demo/compatibility.mjs';

test('contains exactly 50 uniquely named, classified, docs-linked scenarios', () => {
  assert.equal(scenarios.length, 50);
  assert.equal(new Set(scenarios.map((s) => s.id)).size, 50);
  assert.equal(new Set(scenarios.map((s) => s.title)).size, 50);
  for (const s of scenarios) {
    assert.ok(Object.hasOwn(categories, s.category));
    assert.ok(Object.hasOwn(verdicts, s.verdict));
    assert.match(s.source, /^[a-z-]+\.html(?:#[a-z0-9_-]+)?$/);
    assert.ok(s.detail && s.requirement);
  }
  assert.equal(new Set(scenarios.map((s) => s.category)).size, Object.keys(categories).length);
  assert.equal(new Set(scenarios.map((s) => s.verdict)).size, Object.keys(verdicts).length);
});

test('filters combine, search handles case and aliases, and misses are empty', () => {
  assert.equal(findScenarios().length, 50);
  assert.deepEqual(findScenarios({ query: '  POSTGRES localhost ', verdict: 'supported' }).map((s) => s.id), [1]);
  assert.ok(findScenarios({ query: 'bitvise', category: 'limits', verdict: 'gap' }).length === 2);
  assert.equal(findScenarios({ query: 'postgres', verdict: 'gap' }).length, 0);
  assert.equal(findScenarios({ query: 'not-a-real-application' }).length, 0);
});

test('assessment counts all selections, with a gap taking priority over setup', () => {
  assert.deepEqual(assess(new Set()).counts, { supported: 0, conditional: 0, gap: 0 });
  assert.equal(assess(new Set([1])).result, 'supported');
  assert.equal(assess(new Set([1, 2])).result, 'conditional');
  const mixed = assess(new Set([1, 2, 27, 999]));
  assert.equal(mixed.result, 'gap');
  assert.deepEqual(mixed.counts, { supported: 1, conditional: 1, gap: 1 });
  assert.deepEqual(mixed.chosen.map((s) => s.id), [1, 2, 27]);
});

test('post-quantum scenarios distinguish fallback, requirements, and observed negotiation', () => {
  const quantum = findScenarios({ category: 'postquantum' });
  assert.equal(quantum.length, 5);
  assert.match(quantum[0].detail, /fall back to classical/);
  assert.match(quantum[1].requirement, /will not connect/);
  assert.match(quantum[2].detail, /experimental/);
  assert.equal(assess(new Set(quantum.map((s) => s.id))).result, 'gap');
});

test('distinguishes jump-host chaining from composing two SPT supervisors', () => {
  const chains = findScenarios({ query: 'spt chaining', category: 'connection' });
  assert.equal(chains.length, 2);
  assert.match(chains[0].requirement, /do not need to run SPT/);
  assert.match(chains[1].requirement, /Monitor both legs/);
});

test('finds SBOM support and distinguishes it from a vulnerability scan', () => {
  const cases = findScenarios({ query: 'spdx cyclonedx', category: 'deployment' });
  assert.equal(cases.length, 1);
  assert.match(cases[0].requirement, /different questions/);
});
