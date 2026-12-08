import * as checker from 'license-checker-rseidelsohn'

const DENY = /\b(A?GPL|LGPL|SSPL)|UNKNOWN|UNLICENSED/i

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
