import { ScanStatus, scanStatusLabel } from '../components/ScanCoverage'
import { useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { FORMATS, listAllPackageVersions, listFeeds, type Feed, type Me, type Version, type VersionRow } from '../api/client'
import { useMe } from '../api/me'
import { feedChains, QUEUE_CHANGED } from '../components/Layout'
import { PackageUsage } from '../components/PackageUsage'
import { RevokeDialog } from '../components/RevokeDialog'
import { ScanDrawer } from '../components/ScanDrawer'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { StatusChip, statusIcon, statusTone } from '../components/ui/StatusChip'
import { Toast } from '../components/ui/Toast'
import { VersionActionDialog, type VersionAction } from '../components/VersionActionDialog'
import { Digest, humanVersion, Platforms, Published } from '../components/VersionBits'
import { fmtDate } from '../lib/time'

const REQUESTABLE: Version['state'][] = ['discovered', 'rejected', 'expired', 'revoked']

/** Mirrors the server: revoke needs an approved version whose every active feed the caller approves, or a revoker. */
export function canRevoke(v: VersionRow, me: Me | null): boolean {
  if (!me || v.state !== 'approved') return false
  const active = (v.feeds ?? []).filter((f) => f.active)
  return active.length > 0 && (me.revoker || active.every((f) => me.approver_feeds.includes(f.feed)))
}

/** Promotion chains in order (e.g. sandbox → staging → prod), plus feeds only the versions mention. */
function trackChains(feeds: Feed[], versions: VersionRow[]): string[][] {
  const chains = feedChains(feeds).map((c) => c.map((f) => f.name))
  const seen = new Set(chains.flat())
  for (const v of versions)
    for (const f of v.feeds ?? [])
      if (!seen.has(f.feed)) {
        seen.add(f.feed)
        chains.push([f.feed])
      }
  return chains
}

function FeedTrack({ v, chains, now }: { v: VersionRow; chains: string[][]; now: number }) {
  // An unrevoked approval row serves nothing once the version is expired (or no longer approved).
  const served = v.state === 'approved' && (!v.expires_at || Date.parse(v.expires_at) > now)
  const node = (feed: string) => {
    const a = (v.feeds ?? []).find((f) => f.feed === feed)
    const status = !a ? null : !a.active ? 'revoked' : served ? 'approved' : 'expired'
    const tone = status ? statusTone(status) : 'neutral'
    return (
      <span key={feed} className={status ? `track-node tone-${tone}` : 'track-node'}>
        <Icon name={status ? statusIcon(status) : 'circle'} />
        <span>
          {feed}
          <span className="sr-only">
            : {status === 'revoked' ? `revoked ${fmtDate(a?.revoked_at)}` : status === 'expired' ? 'approval not in force' : (status ?? 'not approved')}
          </span>
        </span>
      </span>
    )
  }
  const active = served && (v.feeds ?? []).some((f) => f.active)
  return (
    <div className="track">
      {!['approved', 'revoked', 'discovered'].includes(v.state) && (
        <span>
          <StatusChip status={v.state} />
        </span>
      )}
      {chains.map((c) => (
        <span key={c[0]} className="track-chain">
          {c.map((feed, i) => (
            <span key={feed} className="track-chain">
              {i > 0 && <Icon name="chevronRight" size={12} />}
              {node(feed)}
            </span>
          ))}
        </span>
      ))}
      {active && v.expires_at && <span className="cell-sub">approval expires {fmtDate(v.expires_at)}</span>}
    </div>
  )
}

export function PackagePage() {
  const { format: f, name = '' } = useParams()
  const format = FORMATS.find((x) => x === f)
  const me = useMe()
  const [versions, setVersions] = useState<VersionRow[] | null>(null)
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [failed, setFailed] = useState<unknown>(null)
  const [revoking, setRevoking] = useState<VersionRow | null>(null)
  const [scanOf, setScanOf] = useState<VersionRow | null>(null)
  const [action, setAction] = useState<VersionAction | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [reload, setReload] = useState(0)
  const noticeRef = useRef<HTMLParagraphElement>(null)
  const [now] = useState(() => Date.now())

  useEffect(() => {
    if (!format) return
    const ctl = new AbortController()
    listAllPackageVersions(format, name, ctl.signal).then(
      (r) => setVersions(r),
      (e) => !ctl.signal.aborted && setFailed(e ?? true),
    )
    return () => ctl.abort()
  }, [format, name, reload])

  useEffect(() => {
    const ctl = new AbortController()
    listFeeds(ctl.signal).then(setFeeds, () => undefined)
    return () => ctl.abort()
  }, [])

  useEffect(() => {
    if (notice) noticeRef.current?.focus()
  }, [notice])

  if (!format) return <ErrorState message="Unknown package format." />

  const aliases = (versions ?? []).flatMap((v) => (v.aliases ?? []).map((a) => ({ alias: a, v })))
  const aliasLabel = format === 'npm' ? 'dist-tag' : format === 'oci' ? 'tag' : 'alias'
  const chains = trackChains(feeds, versions ?? [])
  const approved = (versions ?? []).filter((v) => v.state === 'approved').length

  return (
    <section>
      <PageHeader
        crumbs={[{ to: '/packages', label: 'Packages' }]}
        title={name}
        meta={
          <>
            <span className="tag">{format}</span>
            {versions && (
              <span className="muted small">
                {versions.length} version{versions.length === 1 ? '' : 's'} known · {approved} approved
              </span>
            )}
          </>
        }
      />
      <Toast ref={noticeRef} message={notice} onDismiss={() => setNotice(null)} />
      {failed !== null && <ErrorState message="Could not load versions." error={failed} />}
      {failed === null && versions === null && (
        <div className="card">
          <Skeleton rows={6} label="Loading versions…" />
        </div>
      )}
      {versions && (
        <div className="stack-lg">
          <Card title="Versions" aside={<span className="hint">Feeds read left to right along the promotion path</span>}>
            {versions.length === 0 ? (
              <EmptyState icon="package" title="No versions seen yet.">
                Versions appear once a client asks for them through a feed, or when someone requests one.
              </EmptyState>
            ) : (
              <div className="table-wrap">
                <table>
                  <caption className="sr-only">Versions of {name}</caption>
                  <thead>
                    <tr>
                      <th scope="col">Version</th>
                      <th scope="col">Published</th>
                      <th scope="col">Feeds</th>
                      <th scope="col">Scan</th>
                      <th scope="col">
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {versions.map((v) => {
                      const human = humanVersion(v)
                      const promote = v.actions?.promote_to ?? []
                      const request = v.actions?.request_for ?? []
                      return (
                        <tr key={v.id}>
                          <th scope="row">
                            <span className="version-main">{human}</span>
                            {(v.tags ?? []).length > 1 && (
                              <span className="cell-sub">also {(v.tags ?? []).filter((t) => t !== human).join(', ')}</span>
                            )}
                            {v.digest && <Digest digest={v.digest} />}
                            <Platforms platforms={v.platforms} />
                          </th>
                          <td className="nowrap">
                            <Published v={v} now={now} />
                          </td>
                          <td>
                            <FeedTrack v={v} chains={chains} now={now} />
                          </td>
                          <td>
                            {v.scan ? (
                              <button type="button" className="scan-button" aria-label={`Scan details for ${human}: ${scanStatusLabel(v.scan.status, v.scan)}`} onClick={() => setScanOf(v)}>
                                <ScanStatus status={v.scan.status} of={v.scan} />
                                <span className="cell-sub">
                                  {v.scan.findings} {v.scan.findings === 1 ? 'finding' : 'findings'}
                                  {v.scan.findings > 0 ? `, max ${v.scan.max_severity}` : ''}
                                </span>
                              </button>
                            ) : (
                              <span className="muted">Not scanned</span>
                            )}
                          </td>
                          <td className="actions-cell">
                            {promote.map((feed) => (
                              <button key={`p-${feed}`} type="button" className="btn btn-primary btn-sm" onClick={() => setAction({ kind: 'promote', feed, version: v })}>
                                <Icon name="promote" />
                                Promote to {feed}
                              </button>
                            ))}
                            {request.map((feed) => (
                              <button key={`r-${feed}`} type="button" className="btn btn-sm" onClick={() => setAction({ kind: 'request', feed, version: v })}>
                                Request for {feed}
                              </button>
                            ))}
                            {REQUESTABLE.includes(v.state) && (
                              <Link
                                className="btn btn-ghost btn-sm"
                                title="Open the full request form (several feeds, break-glass)"
                                to={`/requests/new?format=${format}&package=${encodeURIComponent(name)}&version=${encodeURIComponent(v.version)}`}
                                aria-label={`Request version ${v.version}`}
                              >
                                Form…
                              </Link>
                            )}
                            {canRevoke(v, me) && (
                              <button type="button" className="btn btn-ghost btn-sm" aria-label={`Revoke version ${v.version}`} onClick={() => setRevoking(v)}>
                                <Icon name="ban" />
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <PackageUsage
            format={format}
            name={name}
            versionLabel={(r) => {
              const v = versions.find((x) => x.id === r.version_id)
              return v ? humanVersion(v) : r.version
            }}
          />

          <Card title={format === 'npm' ? 'Dist-tags' : format === 'oci' ? 'Tags' : 'Aliases'}>
            {aliases.length === 0 ? (
              <EmptyState icon="layers" title={`No ${aliasLabel}s.`} compact>
                Moving {aliasLabel}s resolve to a pinned digest once the version they point at is approved.
              </EmptyState>
            ) : (
              <div className="table-wrap">
                <table>
                  <caption className="sr-only">Aliases of {name} and the digest they currently resolve to</caption>
                  <thead>
                    <tr>
                      <th scope="col">{aliasLabel[0].toUpperCase() + aliasLabel.slice(1)}</th>
                      <th scope="col">Version</th>
                      <th scope="col">Current digest</th>
                    </tr>
                  </thead>
                  <tbody>
                    {aliases.map(({ alias, v }) => (
                      <tr key={alias}>
                        <th scope="row" className="mono">
                          {alias}
                        </th>
                        <td>{humanVersion(v)}</td>
                        <td className="digest">{v.digest ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}
      {revoking && (
        <RevokeDialog
          version={revoking}
          onClose={() => setRevoking(null)}
          onRevoked={(nv) => {
            setVersions((vs) => vs && vs.map((v) => (v.id === nv.id ? { ...v, ...nv, actions: { promote_to: [], request_for: [] } } : v)))
            setNotice(`Version ${nv.version} revoked.`)
            setRevoking(null)
          }}
        />
      )}
      {scanOf && <ScanDrawer versionId={scanOf.id} label={`${name} ${humanVersion(scanOf)}`} onClose={() => setScanOf(null)} />}
      {action && (
        <VersionActionDialog
          action={action}
          onClose={() => setAction(null)}
          onDone={(r) => {
            setAction(null)
            setNotice(r.message)
            window.dispatchEvent(new Event(QUEUE_CHANGED))
            setReload((n) => n + 1)
          }}
        />
      )}
    </section>
  )
}
