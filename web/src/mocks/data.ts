import type { Pkg, Version } from '../api/client'

export const mockPackages: Pkg[] = [
  { id: 1, format: 'terraform', name: 'hashicorp/aws', upstream: 'registry.terraform.io' },
  { id: 2, format: 'terraform', name: 'hashicorp/random', upstream: 'registry.terraform.io' },
  { id: 3, format: 'npm', name: 'lodash', upstream: 'registry.npmjs.org' },
  { id: 4, format: 'npm', name: '@types/node', upstream: 'registry.npmjs.org' },
  { id: 5, format: 'oci', name: 'docker.io/alpine/terragrunt', upstream: 'registry-1.docker.io' },
  { id: 6, format: 'raw', name: 'github.com/tflint/tflint-linux-amd64', upstream: 'github.com' },
]

export const mockVersions = (p: Pkg): Version[] => [
  {
    id: p.id * 10 + 1,
    format: p.format,
    package: p.name,
    version: '1.2.3',
    state: 'approved',
    digest: 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  },
  { id: p.id * 10 + 2, format: p.format, package: p.name, version: '1.3.0', state: 'needs_review' },
]
