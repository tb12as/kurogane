import { compare } from '../composables/rules.ts'
import type { AlertEvent, AuditEntry, RuleCondition, Series } from '../types/models.ts'

const minute = 60000
const day = minute * 1440

export function backtest(series: Series[], condition: RuleCondition, holdMs: number) {
  let incidents = 0, firing = 0, longest = 0, samples = 0
  const wait = Math.ceil(holdMs / minute)
  const labels = Object.entries(condition.labels || {})
  for (const line of series) {
    if (line.metric !== condition.metric) continue
    if (labels.some(([k, v]) => v && line.labels?.[k] !== v)) continue
    let run = 0, previous = -Infinity
    for (const [time, value] of line.points) {
      samples++
      if (time - previous !== minute) run = 0
      previous = time
      if (!compare(value, condition.op, condition.value)) {
        run = 0
        continue
      }
      run++
      const active = run - wait
      if (active === 1) incidents++
      if (active > 0) firing++
      longest = Math.max(longest, active)
    }
  }
  return { incidents, firing, longest, samples }
}

export function forecast(points: Series['points'], now: number) {
  const first = points[0], last = points.at(-1)
  if (!first || !last || last[0] - first[0] < 3 * day || points.length < 120 || now - last[0] > 2 * 3600000)
    return 'Insufficient recent history'
  let x = 0, y = 0, xx = 0, xy = 0, yy = 0
  for (const [time, value] of points) {
    const days = (time - first[0]) / day
    x += days
    y += value
    xx += days * days
    xy += days * value
    yy += value * value
  }
  const n = points.length
  const covariance = xy - x * y / n
  const slope = covariance / (xx - x * x / n)
  if (last[1] >= 100) return 'At capacity'
  if (slope <= 0.01) return 'No sustained growth'
  const fit = covariance * slope / (yy - y * y / n)
  if (!(fit >= 0.7)) return 'Trend too variable'
  const days = Math.ceil((100 - last[1]) / slope)
  let eta = `about ${days} d`
  if (days > 90) eta = 'over 90 days'
  return `+${slope.toFixed(2)} percentage points/day · ${eta} to full · R² ${fit.toFixed(2)}`
}

export interface Incident {
  time: number
  type: 'alert' | 'audit'
  severity: string
  text: string
}

export function timeline(events: AlertEvent[], audit: AuditEntry[], from: number, to: number) {
  const rows: Incident[] = []
  for (const e of events) {
    for (const [date, state] of [[e.started_at, 'Firing'], [e.acked_at, 'Acknowledged'], [e.resolved_at, 'Resolved']] as const) {
      const time = Date.parse(date)
      if (time >= from && time < to)
        rows.push({ time, type: 'alert', severity: e.severity, text: `${state} · ${e.rule_id}: ${e.summary}` })
    }
  }
  for (const e of audit) {
    const time = Date.parse(e.ts)
    if (time >= from && time < to)
      rows.push({ time, type: 'audit', severity: '', text: [e.actor, e.action, e.target].join(' ') })
  }
  return rows.sort((a, b) => a.time - b.time)
}

export function dataGaps(points: Series['points'], from: number, to: number, step: number) {
  const gaps: [number, number][] = []
  let previous = from
  for (const [time] of points) {
    if (time > to || time <= previous) continue
    if (time - previous > 2 * step) gaps.push([previous, time])
    previous = time
  }
  if (to - previous > 2 * step) gaps.push([previous, to])
  return gaps
}

interface Check { check_id: string; status: string; title?: string }
export function changedChecks(before: Check[], after: Check[]) {
  const prior = new Map(before.map(c => [c.check_id, c.status]))
  return after.filter(c => {
    const old = prior.get(c.check_id)
    return (old === 'pass' && c.status === 'fail') || (old === 'fail' && c.status === 'pass')
  })
}
