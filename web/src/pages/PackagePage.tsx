import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { FORMATS, listPackageVersions, type Version } from '../api/client'

export function PackagePage() {
  const { format: f, name = '' } = useParams()
  const format = FORMATS.find((x) => x === f)
  const [versions, setVersions] = useState<Version[] | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    if (!format) return
    const ctl = new AbortController()
    listPackageVersions(format, name, ctl.signal).then(
      (r) => setVersions(r.items),
      () => !ctl.signal.aborted && setFailed(true),
    )
    return () => ctl.abort()
  }, [format, name])

  if (!format) return <p role="alert">Unknown package format.</p>

  return (
    <section>
      <p>
        <Link to="/packages">Back to packages</Link>
      </p>
      <h1>{name}</h1>
      <p className="muted">{format}</p>
      <h2>Versions</h2>
      {failed && <p role="alert">Could not load versions.</p>}
      {!failed && versions === null && <p>Loading…</p>}
      {versions && (
        <table>
          <thead>
            <tr>
              <th scope="col">Version</th>
              <th scope="col">State</th>
            </tr>
          </thead>
          <tbody>
            {versions.map((v) => (
              <tr key={v.id}>
                <td>{v.version}</td>
                <td>{v.state}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
