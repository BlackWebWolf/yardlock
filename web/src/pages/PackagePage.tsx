import { useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { FORMATS, listAllPackageVersions, type Me, type Version, type VersionRow } from '../api/client'
import { useMe } from '../api/me'
import { RevokeDialog } from '../components/RevokeDialog'
import { ageLabel, fmtDate } from '../lib/time'

const REQUESTABLE: Version['state'][] = ['discovered', 'rejected', 'expired', 'revoked']

/** Mirrors the server: revoke needs an approved version whose every active feed the caller approves, or a revoker. */
export function canRevoke(v: VersionRow, me: Me | null): boolean {
  if (!me || v.state !== 'approved') return false
  const active = (v.feeds ?? []).filter((f) => f.active)
  return active.length > 0 && (me.revoker || active.every((f) => me.approver_feeds.includes(f.feed)))
}

function FeedStates({ v }: { v: VersionRow }) {
  const feeds = v.feeds ?? []
  if (feeds.length === 0) return <span>{v.state}</span>
  return (
    <ul className="plain">
      {feeds.map((f) => (
        <li key={f.feed}>
          <strong>{f.feed}</strong>:{' '}
          {f.active
            ? `approved${v.expires_at ? `, expires ${fmtDate(v.expires_at)}` : ''}`
            : `revoked ${fmtDate(f.revoked_at)}`}
        </li>
      ))}
    </ul>
  )
}

function ScanCell({ v }: { v: VersionRow }) {
  const s = v.scan
  if (!s) return <span>Not scanned</span>
  return (
    <span>
      <span className={`badge verdict-${s.status}`}>{s.status}</span>{' '}
      <span className="muted">
        {s.findings} {s.findings === 1 ? 'finding' : 'findings'}
        {s.findings > 0 ? `, max ${s.max_severity}` : ''}
      </span>
    </span>
  )
}

export function PackagePage() {
  const { format: f, name = '' } = useParams()
  const format = FORMATS.find((x) => x === f)
  const me = useMe()
  const [versions, setVersions] = useState<VersionRow[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [revoking, setRevoking] = useState<VersionRow | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const noticeRef = useRef<HTMLParagraphElement>(null)
  const [now] = useState(() => Date.now())

  useEffect(() => {
    if (!format) return
    const ctl = new AbortController()
    listAllPackageVersions(format, name, ctl.signal).then(
      (r) => setVersions(r),
      () => !ctl.signal.aborted && setFailed(true),
    )
    return () => ctl.abort()
  }, [format, name])

  useEffect(() => {
    if (notice) noticeRef.current?.focus()
  }, [notice])

  if (!format) return <p role="alert">Unknown package format.</p>

  const aliases = (versions ?? []).flatMap((v) => (v.aliases ?? []).map((a) => ({ alias: a, v })))
  const aliasLabel = format === 'npm' ? 'dist-tag' : format === 'oci' ? 'tag' : 'alias'

  return (
    <section>
      <p>
        <Link to="/packages">Back to packages</Link>
      </p>
      <h1>{name}</h1>
      <p className="muted">{format}</p>
      <p ref={noticeRef} role="status" tabIndex={-1}>
        {notice}
      </p>
      {failed && <p role="alert">Could not load versions.</p>}
      {!failed && versions === null && <p>Loading…</p>}
      {versions && (
        <>
          <h2>Versions</h2>
          <table>
            <caption className="sr-only">Versions of {name}</caption>
            <thead>
              <tr>
                <th scope="col">Version</th>
                <th scope="col">Published upstream</th>
                <th scope="col">State per feed</th>
                <th scope="col">Scan</th>
                <th scope="col">Last pulled</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {versions.map((v) => (
                <tr key={v.id}>
                  <th scope="row">
                    {v.version}
                    {v.digest && <div className="digest muted">{v.digest}</div>}
                  </th>
                  <td>{ageLabel(v.upstream_published_at, now)}</td>
                  <td>
                    <FeedStates v={v} />
                  </td>
                  <td>
                    <ScanCell v={v} />
                  </td>
                  <td>—</td>
                  <td>
                    {REQUESTABLE.includes(v.state) && (
                      <Link
                        to={`/requests/new?format=${format}&package=${encodeURIComponent(name)}&version=${encodeURIComponent(v.version)}`}
                        aria-label={`Request version ${v.version}`}
                      >
                        Request this version
                      </Link>
                    )}{' '}
                    {canRevoke(v, me) && (
                      <button type="button" aria-label={`Revoke version ${v.version}`} onClick={() => setRevoking(v)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <h2>{format === 'npm' ? 'Dist-tags' : format === 'oci' ? 'Tags' : 'Aliases'}</h2>
          {aliases.length === 0 ? (
            <p>No {aliasLabel}s.</p>
          ) : (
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
                    <th scope="row">{alias}</th>
                    <td>{v.version}</td>
                    <td className="digest">{v.digest ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
      {revoking && (
        <RevokeDialog
          version={revoking}
          onClose={() => setRevoking(null)}
          onRevoked={(nv) => {
            setVersions((vs) => vs && vs.map((v) => (v.id === nv.id ? { ...v, ...nv } : v)))
            setNotice(`Version ${nv.version} revoked.`)
            setRevoking(null)
          }}
        />
      )}
    </section>
  )
}
