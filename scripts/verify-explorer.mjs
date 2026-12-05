// Publishes the source of every contract in deployments/99901.json (and of the libraries they link) on the
// Elysium block explorer (Blockscout), from this repository's build. Run `node scripts/check-deployed.mjs` first:
// it shows that the code matches. Constructor arguments are read from each contract's creation transaction.
//
// Usage: forge build && node scripts/verify-explorer.mjs [name ...]
import { readFileSync, readdirSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'

const RPC = process.env.ELYSIUM_RPC || 'https://rpc.elysium.kinetiq.xyz'
const EXPLORER_API = process.env.ELYSIUM_EXPLORER_API || 'https://elysium.kinetiq.xyz/api'
const only = process.argv.slice(2)
const { contracts } = JSON.parse(readFileSync(new URL('../deployments/99901.json', import.meta.url), 'utf8'))

const rpc = (method, params) =>
  fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })
    .then((r) => r.json())
    .then((j) => j.result)

function artifact(name, file) {
  const dirs = file ? [file.split('/').pop()] : readdirSync('out')
  const hits = dirs.filter((d) => existsSync(join('out', d, `${name}.json`)))
  if (hits.length !== 1) throw new Error(`${name}: ${hits.length} artifacts`)
  const a = JSON.parse(readFileSync(join('out', hits[0], `${name}.json`), 'utf8'))
  return { ...a, path: Object.keys(a.metadata.settings.compilationTarget)[0] }
}

async function status(address) {
  const j = await fetch(`${EXPLORER_API}?module=contract&action=getsourcecode&address=${address}`).then((r) => r.json())
  return j.result?.[0]?.SourceCode ? 'verified' : 'not verified'
}

const done = new Set()
async function verify(label, name, address, file) {
  if (done.has(address.toLowerCase())) return
  done.add(address.toLowerCase())
  const art = artifact(name, file)
  const chain = (await rpc('eth_getCode', [address, 'latest'])).slice(2)

  // linked libraries first (their addresses are read from the deployed code)
  const libs = []
  for (const [libFile, byName] of Object.entries(art.deployedBytecode.linkReferences || {}))
    for (const [lib, refs] of Object.entries(byName)) {
      const r = refs[0]
      const libAddress = '0x' + chain.slice(r.start * 2, (r.start + r.length) * 2)
      libs.push(`${libFile}:${lib}:${libAddress}`)
      await verify(`${label} → ${lib}`, lib, libAddress, libFile)
    }

  if ((await status(address)) === 'verified') return console.log(`already verified  ${label} ${address}`)

  const creation = await fetch(`${EXPLORER_API}?module=contract&action=getcontractcreation&contractaddresses=${address}`)
    .then((r) => r.json())
    .then((j) => j.result[0].creationBytecode.slice(2))
  const compiledLen = art.bytecode.object.length - 2
  const ctorArgs = creation.slice(compiledLen)

  const args = ['verify-contract', address, `${art.path}:${name}`, '--chain-id', '99901', '--verifier', 'blockscout',
    '--verifier-url', `${EXPLORER_API}/`, '--watch']
  if (ctorArgs) args.push('--constructor-args', '0x' + ctorArgs)
  for (const l of libs) args.push('--libraries', l)
  console.log(`verifying  ${label} ${name} ${address}`)
  const out = execFileSync('forge', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  const line = out.split('\n').find((x) => /successfully verified|Fail|Error/i.test(x))
  console.log(`  ${line?.trim() ?? out.trim().split('\n').pop()}`)
}

for (const [label, c] of Object.entries(contracts)) {
  if (only.length && !only.includes(label)) continue
  try {
    await verify(label, c.contract, c.address)
  } catch (e) {
    console.log(`FAILED  ${label}: ${(e.stderr || e.message).toString().trim().split('\n').slice(-3).join(' | ')}`)
  }
}
