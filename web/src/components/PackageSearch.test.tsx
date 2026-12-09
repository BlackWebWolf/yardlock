import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import { server } from '../test-setup'
import { PackageSearch } from './PackageSearch'

const renderAt = (url = '/packages') =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <PackageSearch />
    </MemoryRouter>,
  )

describe('PackageSearch', () => {
  it('lists all packages initially', async () => {
    renderAt()
    expect(await screen.findByRole('link', { name: 'lodash' })).toBeInTheDocument()
    expect(screen.getAllByRole('listitem')).toHaveLength(7)
  })

  it('filters by text', async () => {
    renderAt()
    await screen.findByRole('link', { name: 'lodash' })
    await userEvent.type(screen.getByLabelText('Search packages'), 'hashicorp{Enter}')
    expect(await screen.findByRole('link', { name: 'hashicorp/aws' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'lodash' })).not.toBeInTheDocument()
  })

  it('filters by format', async () => {
    renderAt()
    await screen.findByRole('link', { name: 'lodash' })
    await userEvent.selectOptions(screen.getByLabelText('Format'), 'oci')
    expect(await screen.findByRole('link', { name: 'docker.io/alpine/terragrunt' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'lodash' })).not.toBeInTheDocument()
  })

  it('links to the package page with an encoded name', async () => {
    renderAt('/packages?format=terraform')
    const link = await screen.findByRole('link', { name: 'hashicorp/aws' })
    expect(link).toHaveAttribute('href', '/packages/terraform/hashicorp%2Faws')
  })

  it('shows the empty state', async () => {
    renderAt('/packages?q=zzz')
    expect(await screen.findByText('No packages found.')).toBeInTheDocument()
  })

  it('reports failures', async () => {
    server.use(http.get('*/api/v1/packages', () => HttpResponse.json({ code: 'internal', message: 'x' }, { status: 500 })))
    renderAt()
    expect(await screen.findByRole('alert')).toHaveTextContent('Search failed.')
  })
})
