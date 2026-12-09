import { useState } from 'react'
import type { Platform, VersionRow } from '../api/client'
import { ageLabel } from '../lib/time'
import { Icon } from './ui/Icon'
import { Chip } from './ui/StatusChip'

export const shortDigest = (d: string) => d.replace(/^(sha256:[0-9a-f]{12})[0-9a-f]+$/, '$1')

/** Human label: the tag (or display_version) first; a bare digest only as the last resort. */
export function humanVersion(v: Pick<VersionRow, 'version' | 'display_version' | 'tags'>): string {
  return v.display_version || v.tags?.[0] || (v.version.startsWith('sha256:') ? shortDigest(v.version) : v.version)
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className="btn btn-ghost btn-sm btn-icon copy"
      aria-label={done ? `${label} copied` : label}
      title={done ? 'Copied' : label}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(() => {
          setDone(true)
          setTimeout(() => setDone(false), 1500)
        })
      }}
    >
      <Icon name={done ? 'check' : 'copy'} size={13} />
    </button>
  )
}

export function Digest({ digest }: { digest: string }) {
  return (
    <span className="digest-row">
      <span className="digest" title={digest}>
        {digest}
      </span>
      <CopyButton value={digest} label="Copy digest" />
    </span>
  )
}

export function Platforms({ platforms }: { platforms?: Platform[] }) {
  if (!platforms?.length) return null
  return (
    <span className="chips platforms">
      {platforms.map((p) => {
        const name = p.os || p.arch ? [p.os, p.arch, p.variant].filter(Boolean).join('/') : `platform ${shortDigest(p.digest)}`
        return (
          <span key={p.digest} className={p.os || p.arch ? 'tag tag-mono' : 'tag tag-mono faint'} title={`${name} ${p.digest}`}>
            {name}
          </span>
        )
      })}
    </span>
  )
}

/** Release date with its source; image_config dates come from the image itself and are not verified by the registry. */
export function Published({ v, now }: { v: VersionRow; now: number }) {
  if (v.published_at && v.published_at_source === 'image_config')
    return (
      <span>
        image created {ageLabel(v.published_at, now)}
        <span className="cell-sub">
          <Chip tone="warn" icon="alert" title="Taken from the image config, which the publisher controls">
            unverified
          </Chip>
        </span>
      </span>
    )
  return <>{ageLabel(v.published_at ?? v.upstream_published_at, now)}</>
}
