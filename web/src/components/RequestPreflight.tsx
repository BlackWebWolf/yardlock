import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ApiError, resolveVersion, type FeedPreflightState, type Format, type VersionPreflight } from '../api/client'
import { Icon, type IconName } from './ui/Icon'
import type { Tone } from './ui/StatusChip'
import { CopyButton, shortDigest } from './VersionBits'

export const PREFLIGHT_DEBOUNCE_MS = 300
const MAX_CHECKS = 20

export type Check = { status: 'loading' } | { status: 'error'; message: string } | { status: 'done'; result: VersionPreflight }
const LOADING: Check = { status: 'loading' }

/**
 * Asks the server, debounced, what a request for each version into feeds would run into. feeds null = the
 * feed list is not loaded yet, so nothing is asked.
 */
export function usePreflight(format: Format, pkg: string, versions: string[], feeds: string[] | null): Check[] {
  const vs = versions.slice(0, MAX_CHECKS)
  const key = feeds === null || !pkg || vs.length === 0 ? '' : JSON.stringify([format, pkg, vs, feeds])
  const [state, setState] = useState<{ key: string; checks: Check[] }>({ key: '', checks: [] })
  useEffect(() => {
    if (!key) return
    const [f, p, list, fs] = JSON.parse(key) as [Format, string, string[], string[]]
    const ctl = new AbortController()
    const put = (i: number, c: Check) =>
      !ctl.signal.aborted &&
      setState((s) => {
        const checks = s.key === key ? [...s.checks] : list.map(() => LOADING)
        checks[i] = c
        return { key, checks }
      })
    const timer = setTimeout(() => {
      list.forEach((v, i) =>
        resolveVersion(f, p, v, fs, ctl.signal).then(
          (result) => put(i, { status: 'done', result }),
          (e: unknown) => put(i, { status: 'error', message: e instanceof ApiError ? e.message : 'network error' }),
        ),
      )
    }, PREFLIGHT_DEBOUNCE_MS)
    return () => {
      clearTimeout(timer)
      ctl.abort()
    }
  }, [key])
  if (!key) return []
  return state.key === key ? state.checks : vs.map(() => LOADING)
}

const fmtWhen = (iso: string) => `${iso.replace('T', ' ').slice(0, 16)} UTC`
const list = (xs: string[]) => xs.join(', ')

const isOCIChart = (pkg: string) => pkg.startsWith('oci://') || /[.:]|^localhost$/.test(pkg.split('/')[0])

/** How to use a version from a feed, following docs/clients. */
export function usageHint(format: Format, feed: string, pkg: string, r: NonNullable<VersionPreflight['resolved']>, origin = window.location.origin) {
  const host = new URL(origin).host
  switch (format) {
    case 'oci':
      return `docker pull ${host}/${feed}/${pkg.replace(/^docker\.io\//, '')}${r.digest ? `@${r.digest}` : `:${r.version}`}`
    case 'npm':
      return `npm install ${pkg}@${r.version} --registry ${origin}/${feed}/npm/`
    case 'terraform':
      return `network_mirror { url = "${origin}/${feed}/terraform/providers/" }`
    case 'raw':
      return `curl -fsSLO "${origin}/${feed}/raw/${pkg}/${r.version}/<file>"`
    case 'go':
      return `GOPROXY=${origin}/${feed}/go go get ${pkg}@${r.version}`
    case 'terraform-module':
      return `host "registry.terraform.io" { services = { "modules.v1" = "${origin}/${feed}/terraform-module/v1/" } }`
    case 'helm': {
      if (isOCIChart(pkg)) return `helm pull oci://${host}/${feed}/${pkg.replace(/^oci:\/\//, '')} --version ${r.version}`
      const [alias, chart] = pkg.split('/', 2)
      return `helm repo add ${alias} ${origin}/${feed}/helm/${alias} && helm pull ${alias}/${chart} --version ${r.version}`
    }
  }
}

type Outcome = { tone: Tone; icon: IconName; title: string }

function outcome(p: VersionPreflight): Outcome {
  if (!p.can_request) return { tone: 'danger', icon: 'ban', title: 'Revoked: cannot be requested' }
  if (!p.known) return { tone: 'neutral', icon: 'info', title: 'Not known to Yardlock yet' }
  const states = new Set(p.feeds.map((f) => f.state))
  if (states.has('rejected')) return { tone: 'warn', icon: 'alert', title: 'Rejected before: can be requested again' }
  if (states.has('expired')) return { tone: 'warn', icon: 'hourglass', title: 'Approval expired: can be requested again' }
  if (states.has('requestable') || states.size === 0) return { tone: 'neutral', icon: 'info', title: 'Not approved yet' }
  if (states.has('pending')) return { tone: 'neutral', icon: 'clock', title: 'Already requested' }
  return { tone: 'ok', icon: 'checkCircle', title: 'Already approved: no request needed' }
}

const feedsIn = (p: VersionPreflight, s: FeedPreflightState) => p.feeds.filter((f) => f.state === s).map((f) => f.feed)

function Details({ p }: { p: VersionPreflight }) {
  if (p.revocation) {
    const rv = p.revocation
    return (
      <p>
        Revoked on {fmtWhen(rv.revoked_at)}
        {rv.revoked_by ? ` by ${rv.revoked_by}` : ''}
        {rv.reason ? `: ${rv.reason}` : ''}. Revoked versions are never approved again, so this one cannot be requested. Pick
        another version.
      </p>
    )
  }
  if (!p.known)
    return <p>Submitting fetches it from upstream and scans it; an approver then decides. Add a short justification.</p>
  if (p.feeds.length === 0) return <p>Choose the target feeds to see what a request would do.</p>
  const approved = feedsIn(p, 'approved')
  const pending = p.feeds.filter((f) => f.state === 'pending')
  const requestable = feedsIn(p, 'requestable')
  const rejected = feedsIn(p, 'rejected')
  const expired = feedsIn(p, 'expired')
  return (
    <>
      {rejected.length > 0 && (
        <p>
          Rejected for {list(rejected)} earlier. You can request it again with a new justification; it is scanned again and an
          approver decides again.
        </p>
      )}
      {expired.length > 0 && <p>The approval for {list(expired)} expired. Request it again to renew it.</p>}
      {requestable.length > 0 && (
        <p>Not approved in {list(requestable)} yet. Submitting sends it for scanning; an approver then decides.</p>
      )}
      {pending.map((f) => (
        <p key={f.feed}>
          Already requested for {f.feed} in{' '}
          {f.request_id ? <Link to={`/requests/${f.request_id}`}>request #{f.request_id}</Link> : 'an open request'}. No new request
          is needed.
        </p>
      ))}
      {approved.length > 0 && p.resolved && (
        <>
          <p>Approved in {list(approved)}. No request is needed; use it now:</p>
          <ul className="pull-list" aria-label="How to use it">
            {approved.map((feed) => {
              const cmd = usageHint(p.format, feed, p.package, p.resolved!)
              return (
                <li key={feed}>
                  <code>{cmd}</code>
                  <CopyButton value={cmd} label={`Copy the ${feed} command`} />
                </li>
              )
            })}
          </ul>
        </>
      )}
    </>
  )
}

/** One version's answer from the server, toned by what would happen: never positive before the server says so. */
export function PreflightCard({ pkg, version, check }: { pkg: string; version: string; check: Check }) {
  if (check.status !== 'done') {
    const loading = check.status === 'loading'
    return (
      <div className="callout preflight" data-testid="preflight" data-outcome={check.status}>
        <Icon name={loading ? 'loader' : 'info'} size={20} />
        <div className="callout-body">
          <p className="muted small">{loading ? 'Checking what a request would do…' : 'Could not check this version in advance'}</p>
          <p className="pkg">
            {pkg} <span className="muted">{version}</span>
          </p>
          {!loading && <p>The server still checks it when you submit ({check.message}).</p>}
        </div>
      </div>
    )
  }
  const p = check.result
  const o = outcome(p)
  const r = p.resolved
  const resolvedNote = r && r.version !== version ? (r.version.startsWith('sha256:') ? shortDigest(r.version) : r.version) : ''
  return (
    <div className={`callout preflight tone-${o.tone}`} data-testid="preflight" data-outcome={o.tone}>
      <Icon name={o.icon} size={20} />
      <div className="callout-body">
        <p className="preflight-title">{o.title}</p>
        <p className="pkg">
          {pkg} <span className="muted">{version}</span>
          {resolvedNote && <span className="muted small"> → {resolvedNote}</span>}
        </p>
        <Details p={p} />
      </div>
    </div>
  )
}
