import { render, screen } from '@testing-library/react'
import { ScanStatus, scanStatusLabel } from './ScanCoverage'

describe('ScanStatus', () => {
  it('shows a plain verdict when the server sends no coverage', () => {
    render(<ScanStatus status="pass" of={{ scanner: 'trivy' }} />)
    expect(screen.getByText('pass')).toBeInTheDocument()
  })

  it('never shows a green pass when only the integrity check ran', () => {
    const of = { scanners_ran: ['integrity'], scanners_required: ['integrity', 'trivy'] }
    render(<ScanStatus status="pass" of={of} />)
    expect(screen.queryByText('pass')).not.toBeInTheDocument()
    expect(screen.getByText('integrity only — no vulnerability scan')).toBeInTheDocument()
    expect(screen.getByText('missing trivy')).toBeInTheDocument()
    expect(scanStatusLabel('pass', of)).toBe('integrity only, no vulnerability scan')
  })

  it('is not a green pass while a required scanner is missing', () => {
    const of = { scanners_ran: ['integrity', 'trivy'], scanners_required: ['trivy', 'osv'] }
    const { container } = render(<ScanStatus status="pass" of={of} />)
    expect(screen.getByText('pass, incomplete')).toBeInTheDocument()
    expect(screen.getByText('missing osv')).toBeInTheDocument()
    expect(container.querySelector('.tone-ok')).toBeNull()
  })

  it('keeps a pass when a vulnerability scanner ran too', () => {
    render(<ScanStatus status="pass" of={{ scanners_ran: ['integrity', 'trivy'], scanners_required: ['trivy'] }} />)
    expect(screen.getByText('pass')).toBeInTheDocument()
    expect(screen.queryByText(/missing/)).not.toBeInTheDocument()
  })
})
