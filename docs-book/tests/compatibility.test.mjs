import test from 'node:test';
import assert from 'node:assert/strict';
import { assess, categories, findScenarios, scenarios, verdicts } from '../src/demo/compatibility.mjs';

test('contains exactly 30 uniquely named, classified, docs-linked scenarios', () => {
  assert.equal(scenarios.length, 30);
  assert.equal(new Set(scenarios.map((s) => s.id)).size, 30);
  assert.equal(new Set(scenarios.map((s) => s.title)).size, 30);
  for (const s of scenarios) {
    assert.ok(Object.hasOwn(categories, s.category));
    assert.ok(Object.hasOwn(verdicts, s.verdict));
    assert.match(s.source, /^[a-z-]+\.html(?:#[a-z0-9-]+)?$/);
    assert.ok(s.detail && s.requirement);
  }
  assert.equal(new Set(scenarios.map((s) => s.category)).size, Object.keys(categories).length);
  assert.equal(new Set(scenarios.map((s) => s.verdict)).size, Object.keys(verdicts).length);
});

test('filters combine, search handles case and aliases, and misses are empty', () => {
  assert.equal(findScenarios().length, 30);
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
