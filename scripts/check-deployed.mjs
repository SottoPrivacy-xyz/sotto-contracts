// Compares the contracts compiled from this repository with the code deployed on Elysium (chain id 99901).
//
// For every contract in deployments/99901.json: compile output (out/) vs `eth_getCode` at its address.
// Three parts of the runtime code are not decided by the source, and are masked on both sides:
//   - immutables (constructor arguments, written into the code at deployment);
//   - linked library addresses (Poseidon2, PoseidonT3), which are checked separately: each linked address
//     must itself hold the code of that library compiled from this repository;
//   - the CBOR metadata at the end (a hash of the source files including comments and file paths).
// Everything else (every opcode) must be identical.
//
// Usage: forge build && node scripts/check-deployed.mjs [--rpc <url>]
import { readFileSync, readdirSync, existsSync } from 'node:fs'
import { join } from 'node:path'

const rpcArg = process.argv.indexOf('--rpc')
const RPC = rpcArg > 0 ? process.argv[rpcArg + 1] : process.env.ELYSIUM_RPC || 'https://rpc.elysium.kinetiq.xyz'
const deployments = JSON.parse(readFileSync(new URL('../deployments/99901.json', import.meta.url), 'utf8'))

async function getCode(address) {
  for (let i = 0; ; i++) {
    try {
      const r = await fetch(RPC, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getCode', params: [address, 'latest'] }),
      })
      const j = await r.json()
      if (j.error) throw new Error(j.error.message)
      return j.result.slice(2).toLowerCase()
    } catch (e) {
      if (i >= 3) throw e
      await new Promise((res) => setTimeout(res, 1000 * (i + 1)))
    }
  }
}

/** out/<File>.sol/<Name>.json for a contract name (exactly one artifact must match) */
function artifact(name, file) {
  const hits = file
    ? [file.split('/').pop()].filter((d) => existsSync(join('out', d, `${name}.json`)))
    : readdirSync('out').filter((d) => existsSync(join('out', d, `${name}.json`)))
  if (hits.length !== 1) throw new Error(`${name}: ${hits.length} artifacts`)
  return JSON.parse(readFileSync(join('out', hits[0], `${name}.json`), 'utf8'))
}

/** length in hex chars of the CBOR metadata tail (incl. its 2-byte length) */
const metadataLen = (hex) => (parseInt(hex.slice(-4), 16) + 2) * 2

const IPFS = 'a2646970667358221220' // CBOR {"ipfs": bytes(34)} with the 0x1220 multihash prefix
const results = []
async function check(label, name, address, file) {
  const art = artifact(name, file)
  const dep = art.deployedBytecode
  let compiled = dep.object.replace(/^0x/, '').toLowerCase()
  const chain = await getCode(address)
  const fail = (why) => results.push({ label, name, address, ok: false, why })
  if (!chain) return fail('no code at this address')
  if (compiled.length !== chain.length) return fail(`length differs: compiled ${compiled.length / 2} B, on chain ${chain.length / 2} B`)

  const mask = [] // [start, length] in hex chars
  for (const refs of Object.values(dep.immutableReferences || {})) for (const r of refs) mask.push([r.start * 2, r.length * 2])
  const libs = []
  for (const [file, byName] of Object.entries(dep.linkReferences || {}))
    for (const [lib, refs] of Object.entries(byName))
      for (const r of refs) {
        mask.push([r.start * 2, r.length * 2])
        libs.push({ lib, file, address: '0x' + chain.slice(r.start * 2, (r.start + r.length) * 2) })
      }
  // a library's code starts with PUSH20 <its own address> (call protection), written at deployment
  if (compiled.startsWith('73' + '0'.repeat(40))) mask.push([2, 40])
  // metadata of contracts this one creates (`new X`) is embedded in its code too: mask those IPFS hashes
  for (let i = compiled.indexOf(IPFS); i >= 0; i = compiled.indexOf(IPFS, i + 1)) mask.push([i + IPFS.length, 64])
  const m = metadataLen(compiled)
  if (m !== metadataLen(chain)) return fail('metadata length differs')
  mask.push([compiled.length - m, m])

  const a = compiled.split(''), b = chain.split('')
  for (const [s, l] of mask) for (let i = s; i < s + l; i++) a[i] = b[i] = '0'
  const diff = a.findIndex((c, i) => c !== b[i])
  if (diff >= 0) return fail(`code differs at byte ${Math.floor(diff / 2)}`)
  const exact = compiled.slice(-m) === chain.slice(-m)
  results.push({ label, name, address, ok: true, exact, immutables: Object.keys(dep.immutableReferences || {}).length })

  // each linked library address must hold that library, compiled from this repository
  const seen = new Set()
  for (const l of libs) {
    const k = l.lib + l.address
    if (seen.has(k)) continue
    seen.add(k)
    await check(`${label} → linked ${l.lib}`, l.lib, l.address, l.file)
  }
}

const CONTRACTS = deployments.contracts
for (const [label, c] of Object.entries(CONTRACTS)) await check(label, c.contract, c.address)

let bad = 0
for (const r of results) {
  if (r.ok) console.log(`OK    ${r.label.padEnd(36)} ${r.name.padEnd(24)} ${r.address}${r.exact ? '' : '  (metadata differs: comments/paths)'}`)
  else {
    bad++
    console.log(`FAIL  ${r.label.padEnd(36)} ${r.name.padEnd(24)} ${r.address}  ${r.why}`)
  }
}
console.log(bad ? `\n${bad} contract(s) do not match` : `\nAll ${results.length} contracts match the code on chain`)
process.exit(bad ? 1 : 0)
