import assert from 'node:assert/strict'
import { test } from 'node:test'

import { fundSandbox } from './sandbox.js'

test('funding rejects a failed token-account write', async context => {
  let writes = 0
  context.mock.method(globalThis, 'fetch', async () => {
    writes += 1
    return Response.json(writes === 1 ? { result: null } : { error: { message: 'cold fork unavailable' } })
  })
  await assert.rejects(fundSandbox('http://localhost:8899', 'wallet'), /Sandbox funding failed/)
  assert.equal(writes, 2)
})

test('funding waits for both successful writes per wallet', async context => {
  const methods: string[] = []
  context.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    methods.push(JSON.parse(String(init.body)).method)
    return Response.json({ result: null })
  })
  await fundSandbox('http://localhost:8899', 'wallet-one', 'wallet-two')
  assert.deepEqual(methods, [
    'surfnet_setAccount', 'surfnet_setTokenAccount',
    'surfnet_setAccount', 'surfnet_setTokenAccount',
  ])
})
