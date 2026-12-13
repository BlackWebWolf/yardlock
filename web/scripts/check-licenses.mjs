import * as checker from 'license-checker-rseidelsohn'

// Copyleft and source-available (non-OSI) licences; keep in step with the Go check (Makefile `licenses`).
const DENY =
  /\b(A?GPL|LGPL|SSPL)|\b(BUSL|BSL-1\.1)|Business Source|Elastic[- ]?(License|2\.0)|ELv2|Commons[- ]Clause|UNKNOWN|UNLICENSED/i

const FIXTURES = [
  ['GPL-3.0-only', true],
  ['AGPL-3.0-or-later', true],
  ['LGPL-2.1', true],
  ['SSPL-1.0', true],
  ['BUSL-1.1', true],
  ['Business Source License 1.1', true],
  ['Elastic-2.0', true],
  ['Elastic License 2.0', true],
  ['MIT AND Commons-Clause', true],
  ['Apache-2.0 WITH Commons Clause', true],
  ['UNKNOWN', true],
  ['MIT', false],
  ['Apache-2.0', false],
  ['BSD-3-Clause', false],
  ['ISC', false],
  ['MPL-2.0', false],
  ['BSL-1.0', false],
  ['(MIT OR CC0-1.0)', false],
]
for (const [lic, denied] of FIXTURES) {
  if (DENY.test(lic) !== denied) {
    console.error(`licence deny-list self-test failed for ${JSON.stringify(lic)}: want denied=${denied}`)
    process.exit(2)
  }
}

checker.init({ start: process.cwd(), production: false, excludePrivatePackages: true }, (err, pkgs) => {
  if (err) {
    console.error(err)
    process.exit(2)
  }
  const bad = Object.entries(pkgs).filter(([, p]) => {
    const lic = [p.licenses].flat().join(' ')
    return !lic || DENY.test(lic)
  })
  for (const [name, p] of bad) console.error(`DENIED ${name}: ${[p.licenses].flat().join(', ') || 'none'}`)
  console.log(`checked ${Object.keys(pkgs).length} packages, ${bad.length} denied`)
  process.exit(bad.length ? 1 : 0)
})
