import assert from 'node:assert/strict'
import { test } from 'node:test'
import { changedChecks, dataGaps, backtest, forecast, timeline } from '../app/lib/insights.ts'
import type { AlertEvent, AuditEntry, Series } from '../app/types/models.ts'

test('backtesting isolates labels, resets across gaps and counts only firing minutes', () => {
  const points: Series['points'] = [0, 1, 2, 3, 5, 6, 7, 8].map(m => [m * 60000, 90, 100])
  points[4]![1] = 85
  const lines = ['/', '/srv'].map(mount => ({ metric: 'disk.used_pct', labels: { mount }, points }))
  const rule = { metric: 'disk.used_pct', op: '>' as const, value: 85 }
  assert.deepEqual(backtest(lines, { ...rule, labels: { mount: '/' } }, 120000),
    { incidents: 2, samples: 8, longest: 2, firing: 3 })
  assert.equal(backtest(lines, rule, 0).incidents, 4)
  assert.equal(backtest(lines, { ...rule, labels: { mount: '/gone' } }, 0).samples, 0)
  assert.equal(backtest([{ ...lines[0]!, points: [[0, 90, 90], [120000, 90, 90]] }], rule, 60000).incidents, 0)
})

test('capacity estimates need fresh, dense and consistent growth', () => {
  const points: Series['points'] = Array.from({ length: 168 }, (_, i) => [i * 3600000, 60 + i / 24, 99])
  const now = 168 * 3600000
  assert.match(forecast(points, now), /34 d to full/)
  assert.match(forecast(points.slice(80), now), /Insufficient/)
  assert.match(forecast(points, now + 7200000), /Insufficient/)
  assert.match(forecast(points.map(([t]) => [t, 40, 40]), now), /No sustained/)
  assert.match(forecast(points.map(([t], i) => [t, i % 2 * 50 + i / 20, 90]), now), /variable/)
})

test('timeline sorts mixed records and excludes events outside the half-open window', () => {
  const date = (s: number) => new Date(s * 1000).toISOString()
  const event = { started_at: date(1), acked_at: date(3), resolved_at: date(4), rule_id: 'cpu',
    summary: 'High', severity: 'warning' } as AlertEvent
  const entry = { ts: date(2), action: 'site.toggle', actor: 'ops', target: 'shop' } as AuditEntry
  const rows = timeline([event], [entry], 1000, 4000)
  assert.deepEqual(rows.map(r => r.time), [1000, 2000, 3000])
  assert.equal(rows[1]?.text, 'ops site.toggle shop')
})

test('gaps include missing edges but tolerate one missed interval', () => {
  assert.deepEqual(dataGaps([[30, 1, 1], [50, 1, 1], [90, 1, 1]], 0, 130, 10), [[0, 30], [50, 90], [90, 130]])
  assert.deepEqual(dataGaps([], 0, 130, 10), [[0, 130]])
})

test('regressions and fixes require two comparable results', () => {
  const check = (check_id: string, status: string) => ({ check_id, status })
  assert.deepEqual(changedChecks([check('a', 'pass'), check('b', 'fail'), check('c', 'ignored')],
    [check('b', 'pass'), check('a', 'fail'), check('c', 'fail'), check('d', 'fail')]),
    [check('b', 'pass'), check('a', 'fail')])
})
