import { Modal } from './Modal'
import { Button } from './ui/Button'
import { KeyHint } from './ui/KeyHint'

const GROUPS: { title: string; items: [string, string[]][] }[] = [
  {
    title: 'Anywhere',
    items: [
      ['Show this sheet', ['?']],
      ['Search packages', ['/']],
      ['Go to Requests', ['g', 'r']],
      ['Go to Approvals', ['g', 'a']],
      ['Go to Packages', ['g', 'p']],
      ['Go to Dashboards', ['g', 'd']],
      ['Go to Audit', ['g', 'u']],
    ],
  },
  {
    title: 'Approval queue',
    items: [
      ['Next item', ['j']],
      ['Previous item', ['k']],
      ['Approve selected…', ['a']],
      ['Reject selected…', ['r']],
      ['Open request', ['o']],
    ],
  },
  {
    title: 'In a dialog',
    items: [
      ['Submit the chosen decision', ['Ctrl', 'Enter']],
      ['Close', ['Esc']],
    ],
  },
]

export function ShortcutSheet({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="Keyboard shortcuts" onClose={onClose} wide>
      <div className="shortcuts">
        {GROUPS.map((g) => (
          <section key={g.title} aria-label={g.title}>
            <h3>{g.title}</h3>
            <dl>
              {g.items.map(([label, keys]) => (
                <div key={label} className="contents">
                  <dt>{label}</dt>
                  <dd>
                    <KeyHint keys={keys} />
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
      <div className="actions">
        <Button onClick={onClose}>
          Close
        </Button>
      </div>
    </Modal>
  )
}
