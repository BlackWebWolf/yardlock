import { CopyButton } from './VersionBits'
import { Chip } from './ui/StatusChip'

export const shortKeyId = (k: string) => {
  const m = k.match(/^([\w.-]+:)?([0-9a-f]{8})[0-9a-f]{8,}$/i)
  if (m) return `${m[1] ?? ''}${m[2]}`
  return k.length > 24 ? `${k.slice(0, 20)}…` : k
}

/**
 * Integrity, not an outcome: a valid signature is neutral (never green), invalid or missing is red. `valid` undefined
 * means the gateway did not verify it.
 */
export function Signature({ signed, valid, keyId }: { signed: boolean; valid?: boolean; keyId?: string | null }) {
  if (!signed)
    return (
      <Chip tone="danger" icon="octagon">
        Unsigned (treated as error)
      </Chip>
    )
  return (
    <span className="signature">
      {valid === false ? (
        <Chip tone="danger" icon="xCircle">
          Signature invalid
        </Chip>
      ) : (
        <Chip icon="key">{valid ? 'Signed, verified' : 'Signed, not verified'}</Chip>
      )}
      {keyId && (
        <span className="key-id">
          <span className="mono small" title={keyId}>
            key {shortKeyId(keyId)}
          </span>
          <CopyButton value={keyId} label="Copy key id" />
        </span>
      )}
    </span>
  )
}
